import sqlite3
from unittest.mock import Mock
import pytest
from app_groq import create_app
from auth_sources import parse_windows,parse_linux,ReadResult,SourceError
from collector_store import prepare,commit_window,local_db,public_status
from collect_auth import collect
from test_auth_sources import windows_xml,windows_event,journal_json,journal_entry,KEY,START,END
from test_app import token,post


def live_app(tmp_path):
    return create_app({"TESTING":True,"SIEM_MODE":"live","DB_PATH":tmp_path/"system_metrics.db",
                       "ALLOW_REGISTRATION":False,"CAPTURE":False,"AI_PROVIDER":"disabled","LIVE_INGEST":True})


def client(app):
    c=app.test_client()
    app.extensions["siem_add_user"]("analyst","long-test-password")
    c.get("/login")
    assert c.post("/login",data={"username":"analyst","password":"long-test-password","csrf_token":token(c)}).status_code==302
    return c


@pytest.mark.parametrize("source",["windows","linux"])
def test_checkpoint_atomic_alerts_and_review_survive_restart(tmp_path,source):
    app=live_app(tmp_path)
    c=client(app);path=app.config["DB_PATH"]
    assert c.get("/api/collector-status").json=={"configured":False}
    assert prepare(path,source,KEY,START)==START
    if source=="windows":
        raw=windows_xml(*[windows_event(i) for i in range(5)],windows_event(5,success=True))
        result=parse_windows(raw,KEY,START,END)
    else:
        raw=journal_json(*[journal_entry(i) for i in range(5)],journal_entry(5,message="Accepted password for demo-user from 192.0.2.20 port 55555 ssh2"))
        result=parse_linux(raw,KEY,START,END)
    saved=commit_window(path,source,KEY,START,END,result)
    assert saved["accepted"]==6 and saved["new_alerts"]==2
    assert len(c.get("/api/events").json)==6
    status=c.get("/api/collector-status").json
    assert status["accepted"]==6 and status["examined"]==6 and status["source"]==source and "key_id" not in status
    assert app.test_client().get("/api/collector-status").status_code==401
    assert post(c,"/api/events/ingest",{"events":[result.events[0]]}).status_code==409
    a=c.get("/api/alerts").json[0]
    assert post(c,"/api/alerts/"+a["id"],{"status":"Investigating","note":"Fixture review"}).status_code==200
    assert prepare(path,source,KEY,START)==END
    with pytest.raises(SourceError,match="checkpoint changed"):
        commit_window(path,source,KEY,START,END,result)
    with pytest.raises(SourceError,match="key changed"):
        prepare(path,source,b"changed-key",END)
    with pytest.raises(SourceError,match="Source or"):
        prepare(path,"linux" if source=="windows" else "windows",KEY,END)
    assert commit_window(path,source,KEY,END,END+30,ReadResult([],0,0))["accepted"]==0
    restarted=create_app(dict(app.config))
    c2=restarted.test_client()
    with c2.session_transaction() as sess:sess["user_id"]=1
    assert len(c2.get("/api/alerts").json)==2
    assert next(x for x in c2.get("/api/alerts").json if x["id"]==a["id"])["status"]=="Investigating"
    assert prepare(path,source,KEY,START)==END+30


def test_demo_and_missing_db_cannot_collect(tmp_path):
    app=create_app({"TESTING":True,"SIEM_MODE":"demo","DB_PATH":tmp_path/"demo.db","AI_PROVIDER":"disabled","CAPTURE":False})
    c=app.test_client()
    with c.session_transaction() as sess:sess["user_id"]=1
    assert c.get("/api/collector-status").status_code==404
    with pytest.raises(SourceError,match="never a demo"):
        prepare(app.config["DB_PATH"],"linux",KEY,START)
    with pytest.raises(SourceError,match="not initialized"):
        prepare(tmp_path/"missing.db","linux",KEY,START)
    assert not (tmp_path/"missing.db").exists()
    with pytest.raises(RuntimeError,match="mode mismatch"):
        create_app(dict(app.config,SIEM_MODE="live"))


def test_failed_interval_does_not_advance(tmp_path):
    app=live_app(tmp_path);path=app.config["DB_PATH"]
    prepare(path,"linux",KEY,START)
    result=parse_linux(journal_json(journal_entry(0)),KEY,START,END)
    with pytest.raises(SourceError,match="outside"):
        commit_window(path,"linux",KEY,START+1,END,result)
    with local_db(path) as conn:
        assert conn.execute("SELECT next_second FROM auth_collector").fetchone()[0]==START
        assert conn.execute("SELECT COUNT(*) FROM ingested_events").fetchone()[0]==0
    broken=Mock(side_effect=SourceError("Native read failed"))
    with pytest.raises(SourceError,match="Native read failed"):
        collect("linux",KEY,path,0,30,False,clock=lambda:END+15,reader=broken)
    assert prepare(path,"linux",KEY,START)==START
    with local_db(path) as conn:
        assert public_status(conn)["accepted"]==0


def test_once_reads_sealed_nonoverlapping_intervals(tmp_path):
    app=live_app(tmp_path);path=app.config["DB_PATH"]
    prepare(path,"linux",KEY,START)
    read=Mock(return_value=ReadResult([],0,0))
    collect("linux",KEY,path,0,30,False,clock=lambda:END+15,reader=read)
    assert [call.args[2:] for call in read.call_args_list]==[(START,START+30),(START+30,END)]
    assert prepare(path,"linux",KEY,START)==END


def test_capacity_stop_preserves_checkpoint_and_all_prior_events(tmp_path):
    import json
    from datetime import datetime, timezone
    from ingestion import MAX_EVENTS
    app=live_app(tmp_path);path=app.config["DB_PATH"]
    prepare(path,"linux",KEY,START)
    ts=datetime.fromtimestamp(START-1,timezone.utc).isoformat(timespec="seconds")
    with local_db(path) as conn:
        rows=[(f"OLD-{i}",json.dumps({"id":f"OLD-{i}","timestamp":ts,"kind":"auth_success",
               "src":"192.0.2.20","target":"fixture-account","message":"Successful authentication"})) for i in range(MAX_EVENTS)]
        conn.executemany("INSERT INTO ingested_events VALUES (?,?)",rows)
    result=parse_linux(journal_json(journal_entry(0)),KEY,START,END)
    with pytest.raises(SourceError,match="capacity"):
        commit_window(path,"linux",KEY,START,END,result)
    with local_db(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM ingested_events").fetchone()[0]==MAX_EVENTS
        assert conn.execute("SELECT next_second FROM auth_collector").fetchone()[0]==START


def test_cli_requires_explicit_opt_in(monkeypatch):
    import collect_auth
    monkeypatch.setattr(collect_auth,"load_dotenv",lambda:None)
    monkeypatch.setattr("sys.argv",["collect_auth.py","--source","linux","--once"])
    monkeypatch.setenv("SIEM_MODE","demo")
    mock=Mock(side_effect=AssertionError("Collector must not read or connect"))
    monkeypatch.setattr(collect_auth,"command",mock)
    with pytest.raises(SystemExit) as ex:
        collect_auth.main()
    assert ex.value.code==2
    mock.assert_not_called()


def test_windows_service_observations_upgrade_and_dashboard(tmp_path):
    app=live_app(tmp_path);c=client(app);path=app.config["DB_PATH"]
    prepare(path,"windows",KEY,START)
    # Simulate a previously initialized database with a saved checkpoint.
    commit_window(path,"windows",KEY,START,START+1,ReadResult([],1,1))
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE windows_service_events")
    assert prepare(path,"windows",KEY,START)==START+1
    result=parse_windows(windows_xml(windows_event(1,logon="5",ip="-",success=True),
        windows_event(2,logon="5",ip=""),windows_event(3)),KEY,START+1,END)
    saved=commit_window(path,"windows",KEY,START+1,END,result)
    assert saved["service_accepted"]==2 and saved["accepted"]==1 and saved["total_events"]==3
    assert saved["new_alerts"]==0
    assert len(c.get("/api/events").json)==1 and c.get("/api/alerts").json==[]
    status=c.get("/api/collector-status").json
    assert status["service_successes"]==1 and status["service_failures"]==1
    assert status["examined"]==4 and status["skipped"]==1
    observations=c.get("/api/service-activity").json
    assert observations==list(reversed(result.service_events))
    assert app.test_client().get("/api/service-activity").status_code==401
    assert b'Windows service authentication' in c.get("/").data
    restarted=create_app(dict(app.config))
    with local_db(path) as conn:
        assert public_status(conn)["service_successes"]==1
    assert prepare(path,"windows",KEY,START)==END
    assert restarted.config["DB_PATH"]==path


def test_service_validation_and_combined_capacity(tmp_path,monkeypatch):
    import collector_store
    app=live_app(tmp_path);path=app.config["DB_PATH"]
    prepare(path,"windows",KEY,START)
    result=parse_windows(windows_xml(windows_event(0,logon="5",ip="-",success=True),
        windows_event(1)),KEY,START,END)
    bad=dict(result.service_events[0],src="192.0.2.123")
    with pytest.raises(SourceError,match="Invalid normalized Windows service"):
        commit_window(path,"windows",KEY,START,END,ReadResult([],1,0,[bad]))
    monkeypatch.setattr(collector_store,"MAX_EVENTS",1)
    with pytest.raises(SourceError,match="capacity"):
        commit_window(path,"windows",KEY,START,END,result)
    with local_db(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM windows_service_events").fetchone()[0]==0
        assert conn.execute("SELECT COUNT(*) FROM ingested_events").fetchone()[0]==0
        assert public_status(conn)["examined"]==0
    assert prepare(path,"windows",KEY,START)==START
    monkeypatch.setattr(collector_store,"MAX_EVENTS",2)
    assert commit_window(path,"windows",KEY,START,END,result)["total_events"]==2


def test_services_unavailable_in_demo(tmp_path):
    app=create_app({"TESTING":True,"SIEM_MODE":"demo","DB_PATH":tmp_path/"demo.db","AI_PROVIDER":"disabled","CAPTURE":False})
    c=app.test_client()
    with c.session_transaction() as sess:sess["user_id"]=1
    assert c.get("/api/service-activity").status_code==404
