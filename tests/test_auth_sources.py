from datetime import datetime, timedelta, timezone
import json
from unittest.mock import patch, Mock
import pytest

from auth_sources import (
    parse_windows,parse_linux,SourceError,read_window,command,MAX_RECORDS
)
from detections import detect

KEY=b"fixture-only-key-not-used-in-deployment"
START=int(datetime(2026,1,3,9,tzinfo=timezone.utc).timestamp())
END=START+60
BASE=datetime.fromtimestamp(START,timezone.utc)


def windows_event(i,*,success=False,user="DemoUser",domain="DEMO",ip="192.0.2.20",logon="3",offset=None):
    stamp=(BASE+timedelta(seconds=i if offset is None else offset,microseconds=i)).isoformat().replace("+00:00","Z")
    return f'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{4624 if success else 4625}</EventID>
    <TimeCreated SystemTime="{stamp}"/><EventRecordID>{i+100}</EventRecordID><Computer>fictional-host</Computer>
    </System><EventData><Data Name="TargetUserName">{user}</Data><Data Name="TargetDomainName">{domain}</Data>
    <Data Name="IpAddress">{ip}</Data><Data Name="LogonType">{logon}</Data><Data Name="Unused">fictional-unused-field</Data>
    </EventData></Event>'''


def windows_xml(*records):
    return ("<Events>"+"".join(records)+"</Events>").encode("utf-16")


def journal_entry(i,*,message=None,comm="sshd",offset=None):
    instant=BASE+timedelta(seconds=i if offset is None else offset,microseconds=i)
    return {"__CURSOR":f"fictional-cursor-{i}","__REALTIME_TIMESTAMP":str(int(instant.timestamp()*1_000_000)),
            "_COMM":comm,"MESSAGE":message if message is not None else "Failed password for demo-user from 192.0.2.20 port 55555 ssh2"}


def journal_json(*rows):
    return "\n".join(json.dumps(row) for row in rows).encode()


def test_windows_authentication_evidence_and_aliases():
    records=[windows_event(i,user="DemoUser" if i%2 else "demouser") for i in range(5)]
    records.append(windows_event(5,success=True,ip="::ffff:192.0.2.20"))
    records.extend([windows_event(6,ip="-"),windows_event(7,logon="2"),windows_event(8,ip="2001:db8::1")])
    result=parse_windows(windows_xml(*records),KEY,START,END)
    assert (result.examined,result.skipped,len(result.events))==(9,3,6)
    assert len({e["target"] for e in result.events})==1
    assert {a["rule"] for a in detect(result.events)}=={"AUTH-001","AUTH-002"}
    assert result.events==parse_windows(windows_xml(*records),KEY,START,END).events
    assert "DemoUser" not in str(result.events) and "fictional-host" not in str(result.events) and "Unused" not in str(result.events)
    assert parse_windows(windows_xml(windows_event(1,domain="OTHER")),KEY,START,END).events[0]["target"]!=result.events[0]["target"]
    assert parse_windows(windows_xml(windows_event(1)),b"different-key",START,END).events[0]["target"]!=result.events[0]["target"]


def test_linux_final_ssh_messages_and_scope():
    rows=[journal_entry(i) for i in range(5)]
    rows.append(journal_entry(5,message="Accepted publickey for demo-user from ::ffff:192.0.2.20 port 55555 ssh2: ED25519 SHA256:fictional"))
    rows.extend([journal_entry(6,message="Invalid user demo-user from 192.0.2.20 port 55555"),journal_entry(7,comm="not-sshd"),
                 journal_entry(8,message="Failed password for demo-user from 2001:db8::1 port 55555 ssh2"),
                 journal_entry(9,message="Failed password for invalid user demo-user from 192.0.2.20 port 55555 ssh2",offset=60)])
    result=parse_linux(journal_json(*rows),KEY,START,END)
    assert (result.examined,result.skipped,len(result.events))==(9,3,6)
    assert {a["rule"] for a in detect(result.events)}=={"AUTH-001","AUTH-002"}
    assert "demo-user" not in str(result.events) and "fictional-cursor" not in str(result.events) and "SHA256" not in str(result.events)
    assert parse_linux(journal_json(rows[0]),KEY,START,END).events==result.events[:1]
    assert parse_linux(journal_json(journal_entry(1,message="Failed password for invalid user demo-user from 192.0.2.20 port 55555 ssh2")),KEY,START,END).events[0]["kind"]=="auth_failed"


@pytest.mark.parametrize("raw,parser",[(b"<Events><bad>",parse_windows),(b"<!DOCTYPE Events><Events/>",parse_windows),(b"invalid json",parse_linux),(b'{"MESSAGE":"text"}',parse_linux)])
def test_malformed_source_fails_closed(raw,parser):
    with pytest.raises(SourceError):
        parser(raw,KEY,START,END)


def test_native_limit_and_command_error():
    over=journal_json(*[journal_entry(i) for i in range(MAX_RECORDS+1)])
    with pytest.raises(SourceError,match="record limit"):
        parse_linux(over,KEY,START,END)
    with patch("auth_sources.command",return_value=["native-reader"]),patch("auth_sources.subprocess.run",return_value=Mock(returncode=1,stderr=b"private error",stdout=b"")) as run:
        with pytest.raises(SourceError) as exc:
            read_window("linux",KEY,START,END)
        assert "private error" not in str(exc.value)
        assert run.call_args.kwargs["timeout"]==30 and run.call_args.kwargs["capture_output"]
    with patch("auth_sources.sys.platform","win32"):
        args=command("windows",START,END)
        assert args[1:3]==["qe","Security"] and "/rd:false" in args and "/c:501" in args
        assert any("EventID=4624 or EventID=4625" in p for p in args)


def test_windows_service_logons_without_ip_are_separate():
    records = [windows_event(0, success=True, logon="5", ip="-"),
               windows_event(1, logon="5", ip=""),
               windows_event(2, logon="5", ip="192.0.2.88"),
               windows_event(3, logon="3", ip="-"),
               windows_event(4, logon="2", ip="-")]
    result = parse_windows(windows_xml(*records), KEY, START, END)
    assert (result.examined, result.skipped, len(result.events), len(result.service_events)) == (5, 2, 0, 3)
    assert [e["kind"] for e in result.service_events] == ["auth_success", "auth_failed", "auth_failed"]
    assert all(set(e) == {"id", "timestamp", "kind", "source", "logon_type", "target"} for e in result.service_events)
    assert all(e["logon_type"] == 5 and e["source"] == "windows" for e in result.service_events)
    assert len({e["target"] for e in result.service_events}) == 1
    assert result.service_events == parse_windows(windows_xml(*records), KEY, START, END).service_events
    assert not any(raw in str(result.service_events) for raw in ("DemoUser", "fictional-host", "192.0.2.88"))
    assert detect(result.events) == []
