"""Read-only native authentication sources; raw records are never persisted.

Windows: local Security channel 4624/4625, network/remote-interactive logons
and separate service logon observations (type 5, no source IP).
Linux: local system journal, sshd/sshd-session accepted/failed authentication.
Only unambiguous IPv4-source records enter IP-based correlation. No remote collection.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

from ingestion import normalize_event, STAMP

UTC = timezone.utc
MAX_RECORDS = 500
MAX_OUTPUT = 4 * 1024 * 1024
SSH_FINAL = re.compile(
    r"^(Failed|Accepted) (?:password|publickey|keyboard-interactive(?:/pam)?|hostbased|gssapi-with-mic|none)"
    r" for (?:invalid user )?([^\s]{1,256}) from (\S{1,128}) port [0-9]{1,5}(?: ssh2(?:[: ].*)?)?$"
)


class SourceError(RuntimeError):
    """Sanitized source error: never includes native output."""


@dataclass
class ReadResult:
    events: list
    examined: int
    skipped: int
    service_events: list = field(default_factory=list)


def stamp(second):
    return datetime.fromtimestamp(second, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_ip(raw):
    try:
        addr = ipaddress.ip_address(raw)
    except (ValueError, TypeError):
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        addr = addr.ipv4_mapped
    # Never invent a source for missing addresses or collapse IPv6 to an IPv4 value.
    if not isinstance(addr, ipaddress.IPv4Address) or addr.is_unspecified:
        return None
    return str(addr)


def alias(key, source, identity):
    return "acct-" + hmac.new(key, (source + "\0" + identity).encode("utf-8"), sha256).hexdigest()[:32]


def native_id(key, source, instant, record_id):
    # Microsecond prefix preserves within-second order while hashing the native identity.
    # Native record ID, hostname, journal cursor and username are not persisted.
    return source[0] + "-" + f"{instant.microsecond:06d}" + "-" + hmac.new(
        key, (source + "\0" + instant.isoformat() + "\0" + record_id).encode("utf-8"), sha256
    ).hexdigest()[:28]



def normalized(key, source, identity, address, kind, instant, record_id):
    return normalize_event({
        "id": native_id(key, source, instant, record_id), "timestamp": instant.replace(microsecond=0).isoformat(timespec="seconds"),
        "kind": kind, "src": address, "target": alias(key, source, identity),
    }, synthetic=False)


def service_observation(key, identity, kind, instant, record_id):
    return {
        "id": native_id(key, "windows", instant, record_id),
        "timestamp": instant.replace(microsecond=0).isoformat(timespec="seconds"),
        "kind": kind, "target": alias(key, "windows", identity),
        "logon_type": 5, "source": "windows",
    }


def validate_service_event(event):
    """Strict allowlist prevents raw fields or fabricated IPs entering this stream."""
    if (not isinstance(event, dict) or set(event) != {"id", "timestamp", "kind", "target", "logon_type", "source"}
            or event["source"] != "windows" or type(event["logon_type"]) is not int or event["logon_type"] != 5
            or event["kind"] not in ("auth_success", "auth_failed")
            or not isinstance(event["id"], str) or not re.fullmatch(r"w-[0-9]{6}-[0-9a-f]{28}", event["id"])
            or not isinstance(event["target"], str) or not re.fullmatch(r"acct-[0-9a-f]{32}", event["target"])
            or not isinstance(event["timestamp"], str) or not STAMP.fullmatch(event["timestamp"])):
        raise SourceError("Invalid normalized Windows service observation.")
    try:
        instant = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        if not 2000 <= instant.year <= 2099:
            raise ValueError()
    except ValueError:
        raise SourceError("Invalid normalized Windows service timestamp.") from None
    return {**event, "timestamp": instant.isoformat(timespec="seconds")}


def parse_windows(raw, key, start, end):
    if len(raw) > MAX_OUTPUT:
        raise SourceError("Windows query output exceeds the bounded read limit.")
    # /uni:true produces Unicode output. Support BOM and common XML encodings for fixtures.
    try:
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            xml = raw.decode("utf-16")
        elif b"\x00" in raw[:8]:
            xml = raw.decode("utf-16-le")
        else:
            xml = raw.decode("utf-8-sig")
        if not xml.strip():
            return ReadResult([], 0, 0)
        if "<!DOCTYPE" in xml.upper() or "<!ENTITY" in xml.upper():
            raise ValueError()
        root = ET.fromstring(xml)
        if root.tag.split("}")[-1] != "Events":
            raise ValueError()
        records = list(root)
        if len(records) > MAX_RECORDS:
            raise SourceError("Windows interval reached the native record limit; reduce the collection window.")
    except (UnicodeError, ET.ParseError, ValueError):
        raise SourceError("Windows returned malformed event XML; checkpoint not advanced.") from None
    result = ReadResult([], 0, 0)
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    for record in records:
        if record.tag != "{"+ns["e"]+"}Event":
            raise SourceError("Unexpected Windows XML record; checkpoint not advanced.")
        system = record.find("e:System", ns)
        try:
            event_id = system.findtext("e:EventID", namespaces=ns)
            record_id = system.findtext("e:EventRecordID", namespaces=ns)
            computer = system.findtext("e:Computer", namespaces=ns)
            provider = system.find("e:Provider", ns).get("Name")
            instant = datetime.fromisoformat(system.find("e:TimeCreated", ns).get("SystemTime").replace("Z", "+00:00"))
            if instant.tzinfo is None or not record_id or not record_id.isdigit() or not computer:
                raise ValueError()
            instant = instant.astimezone(UTC)
        except (AttributeError, TypeError, ValueError, OverflowError):
            raise SourceError("Windows record lacks valid identity or timestamp; checkpoint not advanced.") from None
        if not start <= instant.timestamp() < end:
            continue
        result.examined += 1
        fields = {item.get("Name"): item.text or "" for item in record.findall("e:EventData/e:Data", ns)}
        user, domain = fields.get("TargetUserName", ""), fields.get("TargetDomainName", "")
        address = canonical_ip(fields.get("IpAddress", ""))
        if (provider != "Microsoft-Windows-Security-Auditing" or event_id not in {"4624","4625"}
                or not user.strip() or user == "-" or len(user) > 256 or len(domain) > 256):
            result.skipped += 1
            continue
        identity = (domain+chr(0)+user).casefold()
        kind = "auth_success" if event_id == "4624" else "auth_failed"
        native_record = computer+"\0"+record_id
        if fields.get("LogonType") == "5":
            result.service_events.append(service_observation(key, identity, kind, instant, native_record))
        elif fields.get("LogonType") in {"3", "10"} and address:
            result.events.append(normalized(key, "windows", identity, address, kind, instant, native_record))
        else:
            result.skipped += 1
    return result


def parse_linux(raw, key, start, end):
    if len(raw) > MAX_OUTPUT:
        raise SourceError("Journal query output exceeds the bounded read limit.")
    try:
        lines = raw.decode("utf-8").splitlines()
        records = [json.loads(line) for line in lines if line.strip()]
    except (UnicodeError, ValueError):
        raise SourceError("Journal returned malformed JSON; checkpoint not advanced.") from None
    if len(records) > MAX_RECORDS:
        raise SourceError("Journal interval reached the native record limit; reduce the collection window.")
    result = ReadResult([], 0, 0)
    for record in records:
        try:
            micros = record["__REALTIME_TIMESTAMP"]
            cursor = record["__CURSOR"]
            if not isinstance(micros, str) or not micros.isdigit() or not isinstance(cursor, str) or not cursor or len(cursor)>1024:
                raise ValueError()
            instant = datetime(1970,1,1,tzinfo=UTC)+timedelta(microseconds=int(micros))
        except (KeyError, TypeError, ValueError, OverflowError):
            raise SourceError("Journal entry lacks valid cursor or timestamp; checkpoint not advanced.") from None
        if not start <= instant.timestamp() < end:
            continue
        result.examined += 1
        message = record.get("MESSAGE")
        # Match journal metadata from the local process, not user-supplied SYSLOG_IDENTIFIER alone.
        match = SSH_FINAL.fullmatch(message) if isinstance(message,str) and len(message)<=4096 else None
        address = canonical_ip(match[3]) if match else None
        if record.get("_COMM") not in ("sshd","sshd-session") or not match or not address:
            result.skipped += 1
            continue
        result.events.append(normalized(key,"linux",match[2],address,
                             "auth_failed" if match[1]=="Failed" else "auth_success",instant,cursor))
    return result


def command(source, start, end):
    if source == "windows":
        if sys.platform != "win32":
            raise SourceError("Windows event collection requires native Windows.")
        exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wevtutil.exe"
        query = ("*[System[(EventID=4624 or EventID=4625) and "
                 f"TimeCreated[@SystemTime>='{stamp(start)}' and @SystemTime<'{stamp(end)}']]]")
        return [str(exe),"qe","Security","/q:"+query,"/rd:false",f"/c:{MAX_RECORDS+1}",
                "/f:xml","/e:Events","/uni:true"]
    if source == "linux":
        if not sys.platform.startswith("linux"):
            raise SourceError("Journal collection requires native Linux with systemd.")
        exe = next((p for p in ("/usr/bin/journalctl","/bin/journalctl") if Path(p).is_file()),None)
        if not exe:
            raise SourceError("systemd journalctl is unavailable.")
        return [exe,"--system","--no-pager","--output=json","--output-fields=MESSAGE,_COMM",
                f"--since=@{start}",f"--until=@{end}",f"--lines={MAX_RECORDS+1}",
                "_COMM=sshd","+","_COMM=sshd-session"]
    raise SourceError("Unknown native source.")


def read_window(source,key,start,end):
    args=command(source,start,end)
    try:
        # Fixed native command, no shell, no user-provided query, no remote endpoint.
        result=subprocess.run(args,capture_output=True,timeout=30,check=False)
    except (OSError,subprocess.TimeoutExpired):
        raise SourceError("Native log read failed or timed out; verify local access.") from None
    if result.returncode or result.stderr.strip():
        # stderr may contain host identity or other private details.
        raise SourceError("Native log source returned an error or warning; check permissions and availability.")
    parser=parse_windows if source=="windows" else parse_linux
    return parser(result.stdout,key,start,end)
