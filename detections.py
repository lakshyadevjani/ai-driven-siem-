"""Deterministic, evidence-linked correlation for normalized authentication/network events."""
from collections import defaultdict, deque
from datetime import datetime
from hashlib import sha256

WINDOW = 60

# ATT&CK hypotheses, not verified attacker behavior or confirmed compromises.
RULE_METADATA = {
    "AUTH-001": {"id": "T1110.001", "name": "Password Guessing", "url": "https://attack.mitre.org/techniques/T1110/001/"},
    "AUTH-002": {"id": "T1078", "name": "Valid Accounts", "url": "https://attack.mitre.org/techniques/T1078/"},
    "NET-001": {"id": "T1046", "name": "Network Service Discovery", "url": "https://attack.mitre.org/techniques/T1046/"},
    "AUTH-003": {"id": "T1110.003", "name": "Password Spraying", "url": "https://attack.mitre.org/techniques/T1110/003/"},
    "AUTH-004": {"id": "T1110", "name": "Brute Force", "url": "https://attack.mitre.org/techniques/T1110/"},
    "NET-002": {"id": "T1046", "name": "Network Service Discovery", "url": "https://attack.mitre.org/techniques/T1046/"},
}


def attack_mapping(rule):
    return dict(RULE_METADATA[rule]) if rule in RULE_METADATA else None


def event_epoch(event):
    return datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")).timestamp()


def event_order(event):
    return (event_epoch(event), event["id"])


def detect(events):
    """Use sliding event-time windows. Suppress repeat alerts per rule/key for 60 seconds.
    A later qualifying episode can alert again. No actions or external lookups are performed.
    Input is normalized and immutable at ingestion. Results are deterministic for any order.
    """
    failures, connections, by_source, by_account, by_service = (defaultdict(deque) for _ in range(5))
    alerted = {}
    results = []

    def add(rule, severity, title, key, event, evidence, action):
        fingerprint = (rule, key)
        now = event_epoch(event)
        if fingerprint in alerted and now - alerted[fingerprint] <= WINDOW:
            return
        alerted[fingerprint] = now
        ids = [item["id"] for item in evidence]
        results.append({
            "id": sha256(f"{rule}:{':'.join(ids)}".encode()).hexdigest()[:16],
            "rule": rule, "severity": severity, "title": title,
            "timestamp": event["timestamp"], "source": event["src"], "target": event["target"],
            "evidence": ids, "recommendation": action, "attack": attack_mapping(rule),
        })

    def prune(queue, now):
        while queue and now - event_epoch(queue[0]) > WINDOW:
            queue.popleft()
        return queue

    for event in sorted(events, key=event_order):
        now = event_epoch(event)
        key = (event["src"], event["target"])
        if event["kind"] in {"auth_failed", "auth_success"}:
            queue = prune(failures[key], now)
            if event["kind"] == "auth_failed":
                queue.append(event)
                if len(queue) >= 5:
                    add("AUTH-001", "High", "Repeated authentication failures", key, event,
                        list(queue), "Verify the account owner and source, review MFA and authentication logs.")
                source = prune(by_source[event["src"]], now)
                source.append(event)
                if len({e["target"] for e in source}) >= 5:
                    add("AUTH-003", "High", "Authentication failures across multiple accounts",
                        event["src"], event, list(source),
                        "Check shared authentication infrastructure and approved bulk account activity.")
                account = prune(by_account[event["target"]], now)
                account.append(event)
                if len({e["src"] for e in account}) >= 4:
                    add("AUTH-004", "High", "Authentication failures from multiple sources",
                        event["target"], event, list(account),
                        "Review identity provider records and whether the sources are legitimate shared services.")
            elif len(queue) >= 5:
                add("AUTH-002", "High", "Successful login after repeated failures", key, event,
                    [*queue, event], "Confirm whether the login was authorized; review session and account activity.")
        elif event["kind"] == "connection":
            queue = prune(connections[key], now)
            queue.append(event)
            if len({e["port"] for e in queue}) >= 8:
                add("NET-001", "Medium", "Multiple destination ports contacted", key, event,
                    list(queue), "Confirm approved scanning or troubleshooting; review related network logs.")
            service_key = (event["src"], event["port"])
            service = prune(by_service[service_key], now)
            service.append(event)
            if len({e["target"] for e in service}) >= 5:
                add("NET-002", "Medium", "Same service contacted across multiple destinations",
                    service_key, event, list(service),
                    "Confirm authorized health checks, inventory activity or other expected connections.")
    return results
