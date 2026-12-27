"""Scenario-level evaluation using fixed, manually labeled synthetic cases."""
import json
from pathlib import Path
from detections import detect, RULE_METADATA
from ingestion import normalize_batch

CASE_FILE = Path(__file__).resolve().parent / "examples/evaluation_cases.json"
CHALLENGE_FILE = CASE_FILE.with_name("challenge_cases.json")


def metrics(rows):
    tp = sum(r["expected_suspicious"] and r["alerted"] for r in rows)
    fp = sum(not r["expected_suspicious"] and r["alerted"] for r in rows)
    tn = sum(not r["expected_suspicious"] and not r["alerted"] for r in rows)
    fn = sum(r["expected_suspicious"] and not r["alerted"] for r in rows)
    def ratio(n, d):
        return n / d if d else None
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, count=len(rows),
                accuracy=ratio(tp+tn,len(rows)), precision=ratio(tp,tp+fp), recall=ratio(tp,tp+fn),
                f1=ratio(2*tp,2*tp+fp+fn), false_positive_rate=ratio(fp,fp+tn))


def evaluate(cases=None):
    if cases is None:
        cases = json.loads(CASE_FILE.read_text(encoding="utf-8")) + json.loads(CHALLENGE_FILE.read_text(encoding="utf-8"))
    results=[]
    for case in cases:
        alerts=detect(normalize_batch(case["events"]))
        alerted=bool(alerts)
        label=case["expected_suspicious"]
        rules=sorted(set(a["rule"] for a in alerts))
        focus_matched=case["focus_rule"] in rules
        results.append({
            "id":case["id"],"focus_rule":case["focus_rule"],"description":case["description"],
            "expected_suspicious":label,"alerted":alerted,
            "rules":rules, "focus_matched":focus_matched,
            "focus_outcome":("TP" if label else "FP") if focus_matched else ("FN" if label else "TN"),
            "outcome":("TP" if label else "FP") if alerted else ("FN" if label else "TN"),
            "event_count":len(case["events"]),
        })
    return dict(schema="siem-synthetic-evaluation-v1",unit="independent scenario: any candidate alert",
                warning="Curated synthetic exercise; not an estimate of production accuracy.",
                metrics=metrics(results),event_count=sum(r["event_count"] for r in results),
                by_focus_rule={rule:metrics([{**r,"alerted":r["focus_matched"]} for r in results if r["focus_rule"]==rule])
                               for rule in RULE_METADATA}, results=results)


if __name__ == "__main__":
    print(json.dumps(evaluate(),indent=2))
