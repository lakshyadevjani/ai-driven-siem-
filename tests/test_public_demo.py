from unittest.mock import Mock
import pytest

from app_groq import create_app, create_public_app, PUBLIC_NOTES
from test_app import post, token


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setenv("FLASK_SECRET_KEY", "fictional-public-fixture-key-for-tests-only")
    return create_public_app()


def open_demo(app):
    client = app.test_client()
    response = client.get("/", base_url="https://localhost")
    assert response.status_code == 200
    assert b"Reset my demo" in response.data
    assert b"Choose JSON / JSONL file" not in response.data
    assert b"AI investigation assistant" not in response.data
    assert "Secure" in response.headers["Set-Cookie"] and "HttpOnly" in response.headers["Set-Cookie"]
    return client


def test_hosted_sessions_isolate_triage_ingestion_and_reset(app):
    a, b = open_demo(app), open_demo(app)
    assert len(a.get("/api/events").json) == len(b.get("/api/events").json) == 19
    incident = a.get("/api/alerts").json[0]
    url = "/api/alerts/" + incident["id"]
    assert post(a, url, {"status": "Investigating", "note": PUBLIC_NOTES[1]}).status_code == 200
    assert next(r for r in b.get("/api/alerts").json if r["id"] == incident["id"])["status"] == "Open"
    report = a.get(url + "/report").json
    assert report["alert"]["review_history"][0]["note"] == PUBLIC_NOTES[1]
    assert b.get(url + "/report").json["alert"]["review_history"] == []
    batch = a.get("/api/example-batch").json
    result = post(a, "/api/events/ingest", {"events":batch})
    assert result.status_code == 200 and result.json["accepted"] == 14 and result.json["new_alerts"] == 3
    assert len(b.get("/api/events").json) == 19 and len(a.get("/api/events").json) == 33
    assert post(a, "/api/events/ingest", {"events":batch}).json["duplicates"] == 14
    assert a.post("/logout",data={"csrf_token":token(a)}).status_code == 302
    assert a.get("/api/events").status_code == 401
    assert a.get("/").status_code == 200
    assert len(a.get("/api/events").json) == 19
    assert a.get(url + "/report").json["alert"]["review_history"] == []


def test_hosted_rejects_arbitrary_data_and_external_or_live_features(app, monkeypatch):
    denied = Mock(side_effect=AssertionError("Public demo cannot collect or call an AI API"))
    monkeypatch.setattr("app_groq.requests.post",denied)
    monkeypatch.setattr("app_groq.psutil.cpu_percent",denied)
    a = open_demo(app)
    assert a.get("/health").json == {"status":"ok","mode":"demo","public_demo":True}
    assert app.config["DB_PATH"] is None
    assert app.test_client().get("/api/events").status_code == 401
    assert a.get("/register").status_code == 404
    assert a.get("/api/service-activity").status_code == 404
    assert a.get("/api/collector-status").status_code == 404
    assert post(a,"/chat",{"message":"Example"}).status_code == 404
    assert a.get("/system-info").json["cpu_usage"]==36
    extra = a.get("/api/example-batch").json
    extra[0]["id"] = "my-custom-record"
    assert post(a,"/api/events/ingest",{"events":extra}).status_code == 400
    url = "/api/alerts/" + a.get("/api/alerts").json[0]["id"]
    assert post(a,url,{"status":"Investigating","note":"custom-text-not-allowed"}).status_code == 400
    assert a.post(url,json={"status":"Resolved","note":PUBLIC_NOTES[3]}).status_code == 400
    assert a.get(url + "/report").json["alert"]["review_history"] == []
    denied.assert_not_called()


def test_capacity_and_restart_do_not_leak_workspace(app, monkeypatch):
    pool=app.extensions["siem_public_sessions"]
    pool.capacity=2
    a,b=open_demo(app),open_demo(app)
    c=open_demo(app)
    assert len(pool.sessions)==2
    assert a.get("/api/events").status_code==401
    assert b.get("/api/events").status_code==200
    assert c.get("/api/events").status_code==200
    monkeypatch.setattr("public_sessions.time.monotonic",lambda:10**12)
    assert b.get("/api/events").status_code==401
    assert len(pool.sessions)==0


def test_public_entrypoint_ignores_live_environment_and_requires_secret(monkeypatch,tmp_path):
    unused=tmp_path/"private-data"
    for key,value in {"SIEM_MODE":"live","SIEM_CAPTURE":"1","SIEM_LIVE_INGEST":"1","SIEM_ALLOW_REGISTRATION":"1",
                      "SIEM_AI_PROVIDER":"groq","DATA_DIR":str(unused),"FLASK_SECRET_KEY":"fixture-only-public-secret-long-enough"}.items():
        monkeypatch.setenv(key,value)
    app=create_public_app()
    assert app.config["SIEM_MODE"]=="demo" and app.config["AI_PROVIDER"]=="disabled"
    assert not app.config["CAPTURE"] and not app.config["LIVE_INGEST"] and not unused.exists()
    monkeypatch.delenv("FLASK_SECRET_KEY")
    with pytest.raises(RuntimeError,match="Public demo requires"):
        create_public_app()
    with pytest.raises(RuntimeError,match="Public demo requires"):
        create_app({"TESTING":True,"SIEM_MODE":"demo","PUBLIC_DEMO":True,"CAPTURE":False,"LIVE_INGEST":True})
