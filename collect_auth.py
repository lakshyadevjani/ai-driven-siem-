"""Explicit local CLI collector. No collection at import, Flask startup or portfolio load."""
import argparse
import os
from pathlib import Path
import sqlite3
import time

from dotenv import load_dotenv
from auth_sources import SourceError, command, read_window, stamp
from collector_store import prepare, commit_window
from ingestion import IngestError

SEAL_DELAY = 15
ROOT = Path(__file__).resolve().parent


def enabled(name):
    return os.getenv(name,"0").lower() in {"1","true","yes"}


def collect(source,key,path,lookback,window,follow,*,clock=time.time,sleep=time.sleep,reader=read_window):
    start=prepare(path,source,key,int(clock())-lookback*60)
    if start>int(clock()) and start-int(clock())>SEAL_DELAY:
        raise SourceError("Local clock precedes the checkpoint; correct time before collecting.")
    once_horizon=int(clock())-SEAL_DELAY
    while True:
        horizon=int(clock())-SEAL_DELAY if follow else once_horizon
        if start>=horizon:
            if not follow:
                print("No sealed interval remains. Checkpoint:",stamp(start))
                return
            sleep(5)
            continue
        end=min(start+window,horizon)
        result=reader(source,key,start,end)
        summary=commit_window(path,source,key,start,end,result)
        print(f"Through {stamp(end)} (exclusive): {summary['accepted']} accepted, "
              f"{summary['service_accepted']} service observations, {summary['skipped']} unsupported, {summary['duplicates']} duplicates, "
              f"{summary['new_alerts']} new candidate alerts, {summary['total_events']}/{summary['capacity']} stored.",flush=True)
        start=end
        if follow:
            sleep(1)


def main():
    parser=argparse.ArgumentParser(description="Read-only local Windows Security or Linux sshd journal collector.")
    parser.add_argument("--source",required=True,choices=("windows","linux"))
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once",action="store_true",help="Catch up through the current sealed interval, then exit.")
    mode.add_argument("--follow",action="store_true",help="Poll while this command is running; Ctrl+C stops it.")
    parser.add_argument("--lookback-minutes",type=int,default=0,help="First run only, opt-in lookback, 0–60 minutes.")
    parser.add_argument("--window-seconds",type=int,default=30,help="Bounded interval of 1–60 seconds.")
    args=parser.parse_args()
    if not 0<=args.lookback_minutes<=60 or not 1<=args.window_seconds<=60:
        parser.error("Lookback must be 0–60 minutes; window must be 1–60 seconds.")
    load_dotenv()
    secret=os.getenv("FLASK_SECRET_KEY","")
    if (os.getenv("SIEM_MODE","demo").lower()!="live" or not enabled("SIEM_LIVE_INGEST")
            or not enabled("SIEM_AUTH_COLLECTOR") or len(secret)<32 or secret.startswith("replace_")):
        parser.error("Explicit live mode, SIEM_LIVE_INGEST=1, SIEM_AUTH_COLLECTOR=1 and a private FLASK_SECRET_KEY are required.")
    try:
        # Validate the platform before reserving a database checkpoint.
        command(args.source,0,1)
        path=Path(os.getenv("DATA_DIR",ROOT/"data"))/"system_metrics.db"
        collect(args.source,secret.encode("utf-8"),path,args.lookback_minutes,args.window_seconds,args.follow)
    except KeyboardInterrupt:
        print("Collector stopped. Last committed checkpoint is preserved.")
    except (SourceError,sqlite3.Error,IngestError):
        # SourceError messages are allowlisted/sanitized; SQL errors can contain private values.
        import sys
        exc=sys.exc_info()[1]
        print(str(exc) if isinstance(exc,SourceError) else "Local database operation failed; checkpoint unchanged for the failed interval.",file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
