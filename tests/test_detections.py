import json
from pathlib import Path
from detections import detect

EVENTS = json.loads((Path(__file__).parents[1] / "examples/synthetic_events.json").read_text())


def test_demo_rules_and_evidence():
    alerts = detect(EVENTS)
    assert {a["rule"] for a in alerts} == {"AUTH-001", "AUTH-002", "NET-001"}
    assert len(alerts) == 3
    assert {len(a["evidence"]) for a in alerts} == {5, 6, 8}
    assert all(set(a["evidence"]) <= {e["id"] for e in EVENTS} for a in alerts)
    assert detect(list(reversed(EVENTS))) == alerts


def test_benign_events_do_not_alert():
    assert detect([e for e in EVENTS if e["src"] == "192.0.2.20"]) == []


def test_failure_threshold_and_window():
    failures = [e.copy() for e in EVENTS if e["kind"] == "auth_failed"]
    assert detect(failures[:4]) == []
    failures[0]["timestamp"] = "2026-01-01T08:00:00+00:00"
    assert detect(failures) == []


def test_duplicate_destination_ports_do_not_alert():
    events = [dict(e, port=443) for e in EVENTS if e["kind"] == "connection"]
    assert detect(events) == []


def test_success_for_different_account_does_not_correlate():
    events = [dict(e, target="other@demo") if e["kind"] == "auth_success" else e for e in EVENTS]
    assert "AUTH-002" not in {a["rule"] for a in detect(events)}
