"""Deterministic, evidence-linked correlation for synthetic authentication/network events."""
from collections import defaultdict, deque
from datetime import datetime
from hashlib import sha256

WINDOW = 60


def detect(events):
    """Return bounded, deterministic candidate alerts; evidence is not proof of compromise."""
    failures, connections = defaultdict(deque), defaultdict(deque)
    alerted = set()
    results = []

    def add(rule, severity, title, key, event, evidence, action):
        ids = [item["id"] for item in evidence]
        fingerprint = (rule, key)
        if fingerprint in alerted:
            return
        alerted.add(fingerprint)
        results.append({
            "id": sha256(f"{rule}:{':'.join(ids)}".encode()).hexdigest()[:16],
            "rule": rule, "severity": severity, "title": title,
            "timestamp": event["timestamp"], "source": event["src"],
            "target": event["target"], "evidence": ids,
            "recommendation": action,
        })

    def epoch(event):
        return datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")).timestamp()

    for event in sorted(events, key=lambda x: (epoch(x), x["id"])):
        now = epoch(event)
        key = (event["src"], event["target"])
        if event["kind"] in {"auth_failed", "auth_success"}:
            queue = failures[key]
            while queue and now - epoch(queue[0]) > WINDOW:
                queue.popleft()
            if event["kind"] == "auth_failed":
                queue.append(event)
                if len(queue) >= 5:
                    add("AUTH-001", "High", "Repeated authentication failures", key, event,
                        list(queue), "Verify the account owner and source, review MFA and authentication logs.")
            elif len(queue) >= 5:
                add("AUTH-002", "High", "Successful login after repeated failures", key, event,
                    [*queue, event], "Confirm whether the login was authorized; review session and account activity.")
        elif event["kind"] == "connection":
            queue = connections[key]
            while queue and now - epoch(queue[0]) > WINDOW:
                queue.popleft()
            queue.append(event)
            ports = {item["port"] for item in queue}
            if len(ports) >= 8:
                add("NET-001", "Medium", "Multiple destination ports contacted", key, event,
                    list(queue), "Confirm approved scanning or troubleshooting; review related network logs.")
    return results
