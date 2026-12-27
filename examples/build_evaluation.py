"""Build fixed, fictional evaluation cases and a separate interactive ingestion batch.
Labels are authored from the described intent, independently of detector outputs.
No detector code, payloads, credentials or network requests are used here.
"""
import json
from pathlib import Path
from datetime import datetime, timedelta, timezone

ROOT = Path(__file__).resolve().parent
BASE = datetime(2026, 1, 2, 12, tzinfo=timezone.utc)


def make_events(rule, count, interval=3, *, success=False, start=BASE, prefix="EV", same=False):
    rows = []
    for i in range(count):
        kind = "connection" if rule.startswith("NET") else "auth_failed"
        src = f"198.51.100.{20+i}" if rule == "AUTH-004" and not same else "198.51.100.20"
        target = (f"user{i}@demo" if rule == "AUTH-003" and not same else "user@demo") if kind != "connection" else (
            f"192.0.2.{30+i}" if rule == "NET-002" and not same else "192.0.2.30")
        row = dict(id=f"{prefix}-{i+1:03d}", timestamp=(start+timedelta(seconds=i*interval)).isoformat(),
                   kind=kind, src=src, target=target)
        if kind == "connection":
            row["port"] = 8000+i if rule == "NET-001" and not same else 443
        rows.append(row)
    if success:
        rows.append(dict(id=f"{prefix}-{count+1:03d}",timestamp=(start+timedelta(seconds=count*interval)).isoformat(),
                         kind="auth_success",src="198.51.100.20",target="user@demo"))
    return rows


# Positive/negative labels concern suspicious scenario intent, not rule threshold fulfillment.
# The hard negatives are maintenance/normal activity that may resemble attacks.
SPECS = [
 ("AUTH-001",5,False,"Repeated credential guessing candidate","Approved test account verification"),
 ("AUTH-002",5,True,"Simulated account misuse after failures","Owner mistypes password then signs in"),
 ("AUTH-003",5,False,"Simulated broad credential guesses across aliases","Shared client misconfiguration"),
 ("AUTH-004",4,False,"Simulated distributed guesses against one alias","Approved distributed identity test"),
 ("NET-001",8,False,"Simulated service enumeration on one host","Approved inventory scan"),
 ("NET-002",5,False,"Simulated multi-host service discovery","Approved service availability check"),
]


def cases():
    result = []
    for rule, n, success, suspicious, benign in SPECS:
        specs = [
            (True, n, 3, success, False, suspicious+" (compact)"),
            (True, n+2, 4, success, False, suspicious+" (more observations)"),
            (True, n-2, 25, success, False, suspicious+" (sparse/incomplete telemetry)"),
            (False, n, 3, success, False, benign+" (similar pattern)"),
            (False, 1, 3, success, False, "Routine isolated activity"),
            (False, n, 25, success, True, "Routine repeated activity spaced over time"),
        ]
        for expected, count, interval, has_success, same, reason in specs:
            cid=f"CASE-{len(result)+1:02d}"
            rows=make_events(rule,count,interval,success=has_success,prefix=cid,same=same)
            result.append(dict(id=cid,focus_rule=rule,expected_suspicious=expected,description=reason,events=rows))
    return result


def challenge_cases():
    """Second, fixed challenge set: boundary timing and unrelated interleaved activity."""
    rows=[]
    for rule,n,success,suspicious,benign in SPECS:
        for label,span,split,description in [
            (True,60,False,suspicious+" (exact 60-second boundary)"),
            (True,61,False,suspicious+" (just outside the configured window)"),
            (False,60,False,benign+" (boundary burst)"),
            (False,40,True,"Unrelated legitimate events interleaved across distinct correlation keys"),
        ]:
            cid=f"CHALLENGE-{len(rows)+1:02d}"
            events=make_events(rule,n,success=success,prefix=cid,start=BASE+timedelta(days=1))
            for i,e in enumerate(events):
                e["timestamp"]=(BASE+timedelta(days=1,seconds=i*span//(len(events)-1))).isoformat()
                if split:
                    if rule in ("AUTH-001","AUTH-002"):
                        e["src"]=f"198.51.100.{20+i%2}"
                        e["target"]=f"routine{i%2}@demo"
                    elif rule=="AUTH-003":
                        e["src"]=f"198.51.100.{20+i%2}"
                    elif rule=="AUTH-004":
                        e["target"]=f"routine{i%2}@demo"
                    else:
                        e["src"]=f"198.51.100.{20+i%2}"
            rows.append(dict(id=cid,focus_rule=rule,expected_suspicious=label,description=description,events=events))
    return rows


def additional_batch():
    rows=[]
    for rule,n,offset in (("AUTH-003",5,0),("AUTH-004",4,120),("NET-002",5,240)):
        rows.extend(make_events(rule,n,start=BASE+timedelta(seconds=offset),prefix=rule))
    return rows


if __name__ == "__main__":
    for name, data in [("evaluation_cases.json",cases()),("challenge_cases.json",challenge_cases()),("additional_events.json",additional_batch())]:
        (ROOT/name).write_text(json.dumps(data,indent=2)+"\n",encoding="utf-8")
