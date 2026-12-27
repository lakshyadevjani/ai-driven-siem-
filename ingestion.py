"""Bounded offline ingestion of normalized IPv4 authentication/connection metadata."""
import ipaddress
import json
import re
from datetime import datetime, timezone
from detections import event_order

MAX_BATCH = 100
MAX_EVENTS = 2000
MAX_BYTES = 16 * 1024
KINDS = {"auth_failed", "auth_success", "connection"}
DEFAULT_MESSAGES = {
    "auth_failed": "Authentication failed",
    "auth_success": "Successful authentication",
    "connection": "Connection metadata",
}
DOC_NETS = [ipaddress.IPv4Network(x) for x in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
ID = re.compile(r"[A-Za-z0-9_-]{1,40}\Z", re.ASCII)
ACCOUNT = re.compile(r"[A-Za-z0-9_.@-]{1,64}\Z", re.ASCII)
STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|\+00:00)\Z", re.ASCII)


class IngestError(ValueError):
    pass


def ipv4(value, synthetic):
    if not isinstance(value, str):
        raise IngestError("Expected canonical IPv4 address.")
    try:
        addr = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        raise IngestError("Expected canonical IPv4 address.") from None
    if str(addr) != value or (synthetic and not any(addr in net for net in DOC_NETS)):
        raise IngestError("Demo addresses must be in documentation-only IPv4 ranges." if synthetic else "Expected canonical IPv4 address.")
    return str(addr)


def normalize_event(value, synthetic=True):
    if not isinstance(value, dict) or set(value) - {"id", "timestamp", "kind", "src", "target", "port", "message"}:
        raise IngestError("Expected only normalized event fields (no raw logs or credentials).")
    event_id, stamp, kind, target = (value.get(k) for k in ("id", "timestamp", "kind", "target"))
    if not isinstance(event_id, str) or not ID.fullmatch(event_id):
        raise IngestError("Invalid event ID (1–40 letters, digits, dash or underscore).")
    if not isinstance(stamp, str) or not STAMP.fullmatch(stamp):
        raise IngestError("Timestamp must be UTC with seconds (YYYY-MM-DDTHH:MM:SSZ).")
    try:
        utc = datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        raise IngestError("Invalid calendar timestamp.") from None
    if not 2000 <= utc.year <= 2099:
        raise IngestError("Timestamp year must be 2000–2099.")
    if not isinstance(kind, str) or kind not in KINDS:
        raise IngestError("Unsupported event kind.")
    src = ipv4(value.get("src"), synthetic)
    result = {"id": event_id, "timestamp": utc.isoformat(timespec="seconds"), "kind": kind,
              "src": src, "target": target}
    if kind == "connection":
        result["target"] = ipv4(target, synthetic)
        port = value.get("port")
        if type(port) not in (int, float) or not 1 <= port <= 65535 or int(port) != port:
            raise IngestError("Connection port must be an integer from 1 to 65535.")
        result["port"] = int(port)
    elif not isinstance(target, str) or not ACCOUNT.fullmatch(target) or (synthetic and not target.endswith("@demo")) or "port" in value:
        raise IngestError("Authentication target must be a short account alias; demo aliases end in @demo; omit port.")
    # Do not persist arbitrary raw message text; generic message derives from kind.
    # The only permitted imported message field is the exact generated message.
    if "message" in value and value["message"] != DEFAULT_MESSAGES[kind]:
        raise IngestError("Omit message or use the built-in generic event message. No raw log text is stored.")
    result["message"] = DEFAULT_MESSAGES[kind]
    return result


def normalize_batch(raw, synthetic=True):
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_BATCH:
        raise IngestError(f"Submit 1–{MAX_BATCH} normalized events per batch.")
    if len(json.dumps(raw, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_BYTES:
        raise IngestError("Batch exceeds 16 KiB.")
    rows = []
    for i, value in enumerate(raw, 1):
        try:
            rows.append(normalize_event(value, synthetic=synthetic))
        except IngestError as exc:
            raise IngestError(f"Event {i}: {exc}") from None
    return rows


def merge_events(existing, batch, limit=MAX_EVENTS):
    """Atomic append in event order. Exact duplicates are no-ops; late or conflicting IDs rejected.
    No stored records are overwritten or deleted. Existing seeded messages are preserved.
    """
    seen = {e["id"]: e for e in existing}
    fresh = []
    duplicates = 0
    latest = max((event_order(e) for e in existing), default=None)
    for event in sorted(batch, key=event_order):
        prior = seen.get(event["id"])
        if prior is not None:
            # Trusted seed messages can differ from generated import display text.
            if any(prior.get(k) != event.get(k) for k in ("id", "timestamp", "kind", "src", "target", "port")):
                raise IngestError("Conflicting event ID: " + event["id"])
            duplicates += 1
            continue
        if latest is not None and event_order(event) <= latest:
            raise IngestError("Late event: " + event["id"] + ". Append after the latest stored timestamp/ID.")
        fresh.append(event)
        seen[event["id"]] = event
        latest = event_order(event)
    if len(existing) + len(fresh) > limit:
        raise IngestError("Log capacity reached. Export/back up the local database before creating a new session.")
    return sorted([*existing, *fresh], key=event_order), fresh, duplicates
