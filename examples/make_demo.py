"""Generate a fixed, entirely fictional SOC scenario; does not send packets or authenticate."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

events = []
base = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)


def event(offset, kind, src, target, message, port=None):
    item = {"id": f"EV-{len(events)+1:03d}",
            "timestamp": (base + timedelta(seconds=offset)).isoformat(),
            "kind": kind, "src": src, "target": target, "message": message}
    if port is not None:
        item["port"] = port
    events.append(item)


event(0, "auth_success", "192.0.2.20", "analyst@demo", "Routine sign-in")
event(3, "auth_failed", "198.51.100.44", "ops@demo", "Authentication failed")
for i in range(1, 5):
    event(3 + i * 8, "auth_failed", "198.51.100.44", "ops@demo", "Authentication failed")
event(46, "auth_success", "198.51.100.44", "ops@demo", "Successful authentication")
for i, port in enumerate((22, 80, 443, 445, 5432, 8080, 8443, 9000)):
    event(80 + i * 3, "connection", "203.0.113.77", "192.0.2.10", "Fictional connection metadata", port)
for i in range(4):
    event(110 + i * 3, "connection", "192.0.2.20", "192.0.2.10", "Routine web connection", 443)

Path(__file__).with_name("synthetic_events.json").write_text(
    json.dumps(events, indent=2) + "\n", encoding="utf-8")
