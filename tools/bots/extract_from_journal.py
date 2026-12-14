#!/usr/bin/env python3
"""Extract BOTS v3 events straight from the index files, WITHOUT running Splunk.

Same output as extract_bots.py (same envelope, labels, roles, markers), but it reads the
journal.gz files under BOTS_APP_DIR/var/lib/splunk/botsv3/db with a few MB of RAM, instead
of needing the ~4 GB Splunk container. Validated against a real Splunk export: 31,889 of
31,889 events identical (text, sourcetype, timestamp to the millisecond).

  # everything, attack window (defaults), like extract_bots.py
  python3 tools/bots/extract_from_journal.py --out data/events.ndjson

  # add only Sysmon to an existing file (keeps its other sources, replaces any old Sysmon)
  python3 tools/bots/extract_from_journal.py --only sysmon --merge data/events.ndjson --out data/events.ndjson
  # add DNS for the whole day (DomURLs, RUNBOOK section 19)
  python3 tools/bots/extract_from_journal.py --start 2018-08-20T09:00:00Z --end 2018-08-20T16:00:00Z \
      --only dns --merge data/events.ndjson --out data/events.ndjson

BOTS_APP_DIR comes from .env (or --bots-dir). Times are UTC. Standard library only.
"""
import argparse, datetime as dt, glob, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from journal_reader import read_journal
from extract_bots import SOURCES, check_markers, epoch, load_env, reduce_all

def buckets(db_dir, start, end):
    """Bucket folders whose time range [earliest, latest] overlaps [start, end)."""
    out = []
    for b in sorted(glob.glob(os.path.join(db_dir, "db_*"))):
        parts = os.path.basename(b).split("_")
        if len(parts) < 4:
            continue
        latest, earliest = int(parts[1]), int(parts[2])
        if latest >= start and earliest < end and os.path.exists(os.path.join(b, "rawdata", "journal.gz")):
            out.append(b)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", default="2018-08-20T09:45:00Z")
    ap.add_argument("--end", default="2018-08-20T11:50:00Z")
    ap.add_argument("--only", nargs="*", choices=list(SOURCES), help="extract only these labels")
    ap.add_argument("--merge", metavar="FILE", help="existing events file to merge into (other labels kept)")
    ap.add_argument("--max-bytes", type=int, default=65536, help="skip larger events")
    ap.add_argument("--bots-dir", help="the INNER botsv3_data_set folder (default: BOTS_APP_DIR from .env)")
    ap.add_argument("--out", default="data/events.ndjson")
    a = ap.parse_args()

    load_env()
    app = a.bots_dir or os.environ.get("BOTS_APP_DIR")
    if not app:
        sys.exit("Set BOTS_APP_DIR in .env or pass --bots-dir")
    db = os.path.join(app, "var", "lib", "splunk", "botsv3", "db")
    if not os.path.isdir(db):
        sys.exit(f"index folder not found: {db}")
    start, end = epoch(a.start), epoch(a.end)
    wanted = {SOURCES[l][0]: (l, SOURCES[l][1]) for l in (a.only or SOURCES)}

    events, seen, skipped = [], set(), 0
    todo = buckets(db, start, end)
    print(f"{len(todo)} bucket(s) overlap the window", file=sys.stderr)
    for b in todo:
        for e in read_journal(os.path.join(b, "rawdata", "journal.gz")):
            hit = wanted.get(e["sourcetype"])
            if not hit or not start <= e["time"] < end:
                continue
            if len(e["raw"].encode()) > a.max_bytes:
                skipped += 1; continue
            k = (hit[0], e["host"], e["time"], e["raw"])
            if k in seen:                     # replicated buckets can hold the same event twice
                continue
            seen.add(k)
            label, role = hit
            events.append({"t": e["time"], "role": role, "sourcetype": label, "host": e["host"] or "",
                           "event_time": dt.datetime.fromtimestamp(e["time"], dt.timezone.utc)
                                           .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                           "raw": e["raw"]})
    events = reduce_all(events)
    for label in (a.only or SOURCES):
        print(f"{label:17s} {sum(1 for e in events if e['sourcetype'] == label):6d} events", file=sys.stderr)

    if a.merge:
        new_labels = {e["sourcetype"] for e in events} | set(a.only or [])
        kept = 0
        with open(a.merge) as f:
            for line in f:
                e = json.loads(line)
                if e["sourcetype"] not in new_labels:
                    events.append(e); kept += 1
        print(f"merged: kept {kept} events of other sources from {a.merge}", file=sys.stderr)

    events.sort(key=lambda e: e["t"])
    check_markers(events)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    tmp = a.out + ".tmp"
    with open(tmp, "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    os.replace(tmp, a.out)                    # safe even when --out is the --merge file
    print(f"wrote {len(events)} events to {a.out} (skipped {skipped} oversized)", file=sys.stderr)

if __name__ == "__main__":
    main()
