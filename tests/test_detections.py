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


def test_attack_mappings_are_hypotheses_and_seed_evidence_unchanged():
    alerts = {a["rule"]: a for a in detect(EVENTS)}
    assert alerts["AUTH-001"]["attack"]["id"] == "T1110.001"
    assert alerts["AUTH-002"]["attack"]["id"] == "T1078"
    assert alerts["NET-001"]["attack"]["id"] == "T1046"
    assert all(a["attack"]["url"].startswith("https://attack.mitre.org/techniques/") for a in alerts.values())


def test_new_rules_and_repeat_cooldown():
    from datetime import datetime, timedelta
    from ingestion import normalize_batch
    extra = normalize_batch(json.loads((Path(__file__).parents[1] / "examples/additional_events.json").read_text()))
    alerts = detect(EVENTS + extra)
    assert len(alerts) == 6
    assert {a["rule"] for a in alerts} == {"AUTH-001", "AUTH-002", "NET-001", "AUTH-003", "AUTH-004", "NET-002"}
    assert [len(a["evidence"]) for a in alerts[-3:]] == [5, 4, 5]
    repeat = [dict(e, id="R-"+e["id"], timestamp=(datetime.fromisoformat(e["timestamp"])+timedelta(minutes=10)).isoformat()) for e in extra]
    assert len(detect(EVENTS + extra + repeat)) == 9


def test_evaluation_includes_misses():
    from evaluation import evaluate, CASE_FILE
    m = evaluate(json.loads(CASE_FILE.read_text()))["metrics"]
    assert (m["tp"],m["fp"],m["tn"],m["fn"]) == (12,6,12,6)
    assert m["count"] == 36 and m["accuracy"] == 2/3

def test_expanded_evaluation_distinguishes_any_alert_from_focus_rule():
    from evaluation import evaluate
    report=evaluate();m=report["metrics"]
    assert (m["tp"],m["fp"],m["tn"],m["fn"],m["count"]) == (19,12,18,11,60)
    assert report["event_count"]==304
    assert report["by_focus_rule"]["AUTH-002"]["fn"]==2
    case=next(r for r in report["results"] if r["focus_rule"]=="AUTH-002" and "just outside" in r["description"])
    assert case["outcome"]=="TP" and case["focus_outcome"]=="FN" and case["rules"]==["AUTH-001"]
