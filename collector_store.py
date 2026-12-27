"""Atomic, private local database writer for a single explicitly enabled source."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3

from auth_sources import SourceError, MAX_RECORDS, validate_service_event
from detections import detect, event_order
from ingestion import merge_events, normalize_event, IngestError, MAX_EVENTS

SERVICE_SCHEMA = "CREATE TABLE IF NOT EXISTS windows_service_events (id TEXT PRIMARY KEY, payload TEXT NOT NULL)"

SCHEMA = """
CREATE TABLE IF NOT EXISTS siem_metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS auth_collector (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    source TEXT NOT NULL CHECK(source IN ('windows','linux')),
    key_id TEXT NOT NULL,
    next_second INTEGER NOT NULL,
    examined INTEGER NOT NULL DEFAULT 0,
    skipped INTEGER NOT NULL DEFAULT 0,
    accepted INTEGER NOT NULL DEFAULT 0,
    duplicates INTEGER NOT NULL DEFAULT 0,
    new_alerts INTEGER NOT NULL DEFAULT 0,
    last_commit TEXT
);
"""


def key_id(key):
    return hmac.new(key,b"siem-local-auth-collector-key-check-v1",hashlib.sha256).hexdigest()


def ensure_mode(conn, mode):
    """Record DB purpose; don't silently repurpose a previously initialized database."""
    conn.executescript(SCHEMA)
    conn.execute(SERVICE_SCHEMA)
    prior=conn.execute("SELECT value FROM siem_metadata WHERE name='mode'").fetchone()
    if prior and prior[0]!=mode:
        raise RuntimeError("Database mode mismatch. Use a separate demo and live database.")
    if mode=="live" and conn.execute("SELECT 1 FROM demo_events LIMIT 1").fetchone():
        raise RuntimeError("Synthetic events found in live database. Use a separate database.")
    if mode=="demo" and (conn.execute("SELECT 1 FROM ingested_events LIMIT 1").fetchone()
                         or conn.execute("SELECT 1 FROM windows_service_events LIMIT 1").fetchone()):
        raise RuntimeError("Private normalized events found in demo database. Use a separate database.")
    conn.execute("INSERT OR IGNORE INTO siem_metadata(name,value) VALUES('mode',?)",(mode,))


@contextmanager
def local_db(path):
    # Never create a new database or follow an accidental default into demo storage.
    try:
        conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=rw",uri=True,timeout=10)
    except (sqlite3.Error, ValueError):
        raise SourceError("Live database is not initialized. Start the local SIEM first.") from None
    conn.row_factory=sqlite3.Row
    try:
        with conn:
            mode=conn.execute("SELECT value FROM siem_metadata WHERE name='mode'").fetchone()
            if not mode or mode[0]!="live":
                raise SourceError("Collector requires an initialized live database, never a demo database.")
            # Additive schema migration for existing live databases; no checkpoint rewind.
            conn.execute(SERVICE_SCHEMA)
            yield conn
    finally:
        conn.close()


def prepare(path,source,key,start):
    """Reserve the single source and resume its durable checkpoint."""
    if source not in ("windows","linux"):
        raise SourceError("Unsupported native source.")
    with local_db(path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        state=conn.execute("SELECT * FROM auth_collector WHERE singleton=1").fetchone()
        if state:
            if state["source"]!=source or not hmac.compare_digest(state["key_id"],key_id(key)):
                raise SourceError("Source or pseudonym key changed. Preserve this database; use a separate live database.")
            return state["next_second"]
        stored=[json.loads(row[0]) for row in conn.execute("SELECT payload FROM ingested_events UNION ALL SELECT payload FROM windows_service_events")]
        if stored and max(event_order(e)[0] for e in stored)>=start:
            raise SourceError("Requested start overlaps existing normalized events. Use a later start or a separate live database.")
        conn.execute("INSERT INTO auth_collector(singleton,source,key_id,next_second) VALUES(1,?,?,?)",(source,key_id(key),start))
        return start


def commit_window(path,source,key,start,end,result):
    """Insert normalized events, candidate alerts and new checkpoint in one transaction."""
    if not start<end or end-start>60 or not 0<=result.skipped<=result.examined<=MAX_RECORDS or len(result.events)+len(result.service_events)!=result.examined-result.skipped:
        raise SourceError("Invalid bounded native collector interval.")
    clean=[normalize_event(e,synthetic=False) for e in result.events]
    service_clean=[validate_service_event(e) for e in result.service_events]
    if service_clean and source!="windows":
        raise SourceError("Windows service observations require the Windows source.")
    if any(not start<=event_order(e)[0]<end for e in clean+service_clean):
        raise SourceError("Native event lies outside the sealed interval.")
    with local_db(path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        state=conn.execute("SELECT * FROM auth_collector WHERE singleton=1").fetchone()
        if not state or state["source"]!=source or state["key_id"]!=key_id(key) or state["next_second"]!=start:
            raise SourceError("Collector checkpoint changed. Stop overlapping collectors and restart.")
        stored=[json.loads(row[0]) for row in conn.execute("SELECT payload FROM ingested_events")]
        services=[validate_service_event(json.loads(row[0])) for row in conn.execute("SELECT payload FROM windows_service_events")]
        try:
            merged,fresh,duplicates=merge_events(stored,clean,limit=MAX_EVENTS-len(services))
            service_merged,service_fresh,service_duplicates=merge_events(services,service_clean,limit=MAX_EVENTS-len(merged))
            if {e["id"] for e in merged} & {e["id"] for e in service_merged}:
                raise IngestError("Conflicting cross-stream event ID.")
            duplicates += service_duplicates
        except IngestError:
            raise SourceError("Native batch conflicts with stored events or reaches capacity. Checkpoint unchanged; preserve the database.") from None
        for e in fresh:
            conn.execute("INSERT INTO ingested_events(id,payload) VALUES(?,?)",(e["id"],json.dumps(e)))
        for e in service_fresh:
            conn.execute("INSERT INTO windows_service_events(id,payload) VALUES(?,?)",(e["id"],json.dumps(e)))
        new_alerts=0
        for a in detect(merged):
            new_alerts+=conn.execute("INSERT OR IGNORE INTO alerts(id,payload) VALUES(?,?)",(a["id"],json.dumps(a))).rowcount
        conn.execute("""UPDATE auth_collector SET next_second=?, examined=examined+?, skipped=skipped+?,
            accepted=accepted+?, duplicates=duplicates+?, new_alerts=new_alerts+?,last_commit=? WHERE singleton=1""",
            (end,result.examined,result.skipped,len(fresh),duplicates,new_alerts,datetime.now(timezone.utc).isoformat(timespec="seconds")))
        return dict(accepted=len(fresh),duplicates=duplicates,new_alerts=new_alerts,examined=result.examined,
                    skipped=result.skipped,service_accepted=len(service_fresh),total_events=len(merged)+len(service_merged),capacity=MAX_EVENTS)


def public_status(conn):
    row=conn.execute("SELECT source,next_second,examined,skipped,accepted,duplicates,new_alerts,last_commit FROM auth_collector WHERE singleton=1").fetchone()
    if not row:
        return {"configured":False}
    data=dict(row)
    data["checkpoint_utc"]=datetime.fromtimestamp(data.pop("next_second"),timezone.utc).isoformat(timespec="seconds")
    rows=conn.execute("SELECT json_extract(payload,'$.kind'), COUNT(*) FROM windows_service_events GROUP BY 1").fetchall()
    counts={row[0]:row[1] for row in rows}
    return {"configured":True,**data,"service_successes":counts.get("auth_success",0),
            "service_failures":counts.get("auth_failed",0)}


def service_activity(conn):
    """Latest 50 pseudonymized observations, separate from IP correlation."""
    return [validate_service_event(json.loads(row[0])) for row in conn.execute(
        "SELECT payload FROM windows_service_events ORDER BY json_extract(payload,'$.timestamp') DESC,id DESC LIMIT 50")]
