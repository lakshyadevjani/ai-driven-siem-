import re
import sqlite3
from unittest.mock import Mock
import pytest
from app_groq import create_app

@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "SIEM_MODE":"demo", "DB_PATH":tmp_path/"demo.db",
                       "ALLOW_REGISTRATION":True, "AI_PROVIDER":"disabled", "CAPTURE":False})


def token(client):
    with client.session_transaction() as sess:
        return sess["csrf"]


def authenticated(app):
    client = app.test_client()
    client.get("/register")
    assert client.post("/register", data={"username":"analyst","password":"Test-only-password-2026",
                      "csrf_token":token(client)}).status_code == 302
    client.get("/login")
    assert client.post("/login", data={"username":"analyst","password":"Test-only-password-2026",
                      "csrf_token":token(client)}).status_code == 302
    return client


def post(client, url, data):
    return client.post(url, json=data, headers={"X-CSRF-Token":token(client)})


def test_health_and_unauthorized(app):
    c=app.test_client()
    assert c.get("/health").json == {"status":"ok","mode":"demo"}
    assert c.get("/").status_code == 302
    for route in ("/api/alerts","/api/events","/logs","/network-requests","/system-info","/server-status","/get_recent_logs"):
        assert c.get(route).status_code == 401


def test_login_hash_and_secure_headers(app):
    c=authenticated(app)
    response=c.get("/")
    assert response.status_code == 200
    assert b"Investigation console" in response.data
    assert "script-src 'self'" in response.headers["Content-Security-Policy"]
    assert response.headers["Cache-Control"]=="no-store"
    with sqlite3.connect(app.config["DB_PATH"]) as conn:
        assert "Test-only-password" not in conn.execute("SELECT password_hash FROM users").fetchone()[0]


def test_csrf_and_logout(app):
    c=authenticated(app)
    assert c.post("/logout").status_code == 400
    assert c.post("/logout",headers={"X-CSRF-Token":"é"}).status_code==400
    assert c.post("/logout",data={"csrf_token":token(c)}).status_code==302
    assert c.get("/api/alerts").status_code==401


def test_pagination_search_and_metrics(app):
    c=authenticated(app)
    assert len(c.get("/logs").json) == 19
    assert len(c.get("/network-requests").json) == 12
    assert c.get("/logs?page=2").json == []
    for page in ("abc","0","-1","102"):
        assert c.get("/logs?page="+page).status_code==400
        assert c.get("/network-requests?page="+page).status_code==400
    assert len(post(c,"/search-logs",{"query":"Authentication failed"}).json)==5
    assert post(c,"/search-logs",{"query":42}).status_code==400
    assert c.get("/system-info").json["cpu_usage"]==36


def test_triage_persists_across_restart(app):
    c=authenticated(app)
    alerts=c.get("/api/alerts").json
    assert len(alerts)==3
    a=alerts[0]
    assert c.post("/api/alerts/"+a["id"],json={"status":"Resolved"}).status_code==400
    assert post(c,"/api/alerts/"+a["id"],{"status":"Investigating","note":"Check authorized maintenance"}).status_code==200
    assert post(c,"/api/alerts/"+a["id"],{"status":"unknown"}).status_code==400
    assert post(c,"/api/alerts/missing",{"status":"Open"}).status_code==404
    reloaded=create_app(dict(app.config))
    c2=reloaded.test_client()
    with c2.session_transaction() as sess: sess["user_id"]=1
    saved=next(x for x in c2.get("/api/alerts").json if x["id"]==a["id"])
    assert saved["status"]=="Investigating" and saved["note"]=="Check authorized maintenance"


def test_no_external_request_by_default(app, monkeypatch):
    network=Mock(side_effect=AssertionError("Unexpected outbound request"))
    monkeypatch.setattr("app_groq.requests.post",network)
    monkeypatch.setattr("app_groq.psutil.cpu_percent",network)
    c=authenticated(app)
    assert c.get("/system-info").status_code==200
    assert post(c,"/chat",{"message":"How can I investigate?"}).json["provider"]=="disabled"
    network.assert_not_called()


def test_chat_opt_in_no_raw_telemetry(app, monkeypatch):
    c=authenticated(app)
    app.config.update(AI_PROVIDER="groq",GROQ_API_KEY="test-key")
    r=Mock()
    r.json.return_value={"choices":[{"message":{"content":"Review the source."}}]}
    network=Mock(return_value=r)
    monkeypatch.setattr("app_groq.requests.post", network)
    assert post(c,"/chat",{"message":"How can I investigate?"}).json["response"]=="Review the source."
    kwargs=network.call_args.kwargs
    assert kwargs["json"]["messages"][-1]["content"]=="How can I investigate?"
    assert "198.51.100.44" not in str(kwargs["json"])
    assert kwargs["timeout"]==(4,25) and kwargs["allow_redirects"] is False


def test_live_is_separate_and_registration_disabled(tmp_path):
    app=create_app({"TESTING":True,"SIEM_MODE":"live","DB_PATH":tmp_path/"live.db",
                    "ALLOW_REGISTRATION":False,"CAPTURE":False,"AI_PROVIDER":"disabled"})
    c=app.test_client()
    assert c.get("/register").status_code==404
    app.extensions["siem_add_user"]("analyst","long-test-password")
    c.get("/login")
    assert c.post("/login",data={"username":"analyst","password":"long-test-password","csrf_token":token(c)}).status_code==302
    assert c.get("/api/events").json==[] and c.get("/api/alerts").json==[]


def test_login_rate_limit(app):
    c=app.test_client()
    c.get("/login")
    for _ in range(10):
        assert c.post("/login",data={"username":"missing","password":"incorrect","csrf_token":token(c)}).status_code==200
    assert c.post("/login",data={"username":"missing","password":"incorrect","csrf_token":token(c)}).status_code==429


def test_false_positive_audit_and_report(app):
    c = authenticated(app)
    a = next(x for x in c.get("/api/alerts").json if x["rule"] == "AUTH-001")
    base = "/api/alerts/" + a["id"]
    assert a["attack"]["id"] == "T1110.001"
    assert post(c, base, {"status": "False positive", "note": "  "}).status_code == 400
    assert post(c, base, {"status": "Investigating", "note": "Review fictional login"}).status_code == 200
    assert post(c, base, {"status": "False positive", "note": "Authorized test; fictional example"}).status_code == 200
    assert post(c, base, {"status": "False positive", "note": "Authorized test; fictional example"}).status_code == 200
    report = c.get(base + "/report")
    assert report.status_code == 200 and "attachment" in report.headers["Content-Disposition"]
    data = report.json
    assert data["schema"] == "siem-incident-report-v1" and data["data_mode"] == "synthetic"
    assert data["alert"]["status"] == "False positive"
    history = data["alert"]["review_history"]
    assert len(history) == 2 and history[0]["previous_status"] == "Investigating"
    assert history[0]["analyst"] == "analyst"
    assert sum(e["matched_evidence"] for e in data["timeline"]) == 5
    assert len(data["timeline"]) == 6
    assert app.test_client().get(base + "/report").status_code == 401
    assert c.get("/api/alerts/missing/report").status_code == 404
    reloaded = create_app(dict(app.config))
    c2 = reloaded.test_client()
    with c2.session_transaction() as sess:
        sess["user_id"] = 1
    saved = c2.get(base + "/report").json
    assert saved["alert"]["status"] == "False positive" and len(saved["alert"]["review_history"]) == 2


def test_ingestion_is_atomic_idempotent_and_preserves_reviews(app):
    c=authenticated(app)
    base=c.get("/api/events").json
    seed=c.get("/api/alerts").json[0]
    assert post(c,"/api/alerts/"+seed["id"],{"status":"Investigating","note":"Original review"}).status_code==200
    extra=c.get("/api/example-batch").json
    assert len(extra)==14
    assert c.post("/api/events/ingest",json={"events":extra}).status_code==400
    assert app.test_client().post("/api/events/ingest",json={"events":extra}).status_code in (400,401)
    assert post(c,"/api/events/ingest",{"events":[extra[0],dict(extra[1],src="8.8.8.8")]}).status_code==400
    assert c.get("/api/events").json==base
    result=post(c,"/api/events/ingest",{"events":extra})
    assert result.status_code==200 and result.json["accepted"]==14 and result.json["new_alerts"]==3
    assert result.json["total_events"]==33
    dup=post(c,"/api/events/ingest",{"events":extra}).json
    assert dup["accepted"]==0 and dup["duplicates"]==14 and dup["new_alerts"]==0
    assert post(c,"/api/events/ingest",{"events":[dict(extra[0],target="different@demo")]}).status_code==400
    assert post(c,"/api/events/ingest",{"events":[dict(extra[0],id="late")]}).status_code==400
    alerts=c.get("/api/alerts").json
    assert len(alerts)==6 and next(a for a in alerts if a["id"]==seed["id"])["status"]=="Investigating"
    distributed=next(a for a in alerts if a["rule"]=="AUTH-004")
    report=c.get("/api/alerts/"+distributed["id"]+"/report").json
    assert len({e["src"] for e in report["timeline"] if e["matched_evidence"]})==4
    assert c.get("/api/evaluation").json["metrics"]["fn"]==11
    reloaded=create_app(dict(app.config))
    c2=reloaded.test_client()
    with c2.session_transaction() as sess: sess["user_id"]=1
    assert len(c2.get("/api/events").json)==33 and len(c2.get("/api/alerts").json)==6


def test_live_ingestion_opt_in(tmp_path):
    config={"TESTING":True,"SIEM_MODE":"live","DB_PATH":tmp_path/"live.db","ALLOW_REGISTRATION":False,"CAPTURE":False,"AI_PROVIDER":"disabled"}
    app=create_app(dict(config,LIVE_INGEST=True))
    app.extensions["siem_add_user"]("analyst","long-test-password")
    c=app.test_client()
    c.get("/login")
    assert c.post("/login",data={"username":"analyst","password":"long-test-password","csrf_token":token(c)}).status_code==302
    rows=[{"id":f"L{i}","timestamp":f"2026-01-01T09:00:0{i}Z","kind":"auth_failed","src":"10.0.0.1","target":"local-account"} for i in range(5)]
    assert post(c,"/api/events/ingest",{"events":rows}).json["new_alerts"]==1
    a=c.get("/api/alerts").json[0]
    assert c.get("/api/alerts/"+a["id"]+"/report").json["data_mode"]=="local-normalized"
    assert c.get("/api/example-batch").status_code==404
    disabled=create_app(dict(config,LIVE_INGEST=False))
    c2=disabled.test_client()
    with c2.session_transaction() as sess: sess["user_id"]=1; sess["csrf"]="test-token"
    assert post(c2,"/api/events/ingest",{"events":rows}).status_code==403
    assert c2.get("/api/events").json==[]
