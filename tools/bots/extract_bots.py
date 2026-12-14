#!/usr/bin/env python3
"""Export raw events for 5 source types from the temporary Splunk BOTS v3
container and write them as envelope NDJSON for the replayer.

The envelope uses OUR source labels (cisco_asa, windows_security,
linux_auth, apache_access, sysmon), so nothing downstream knows about Splunk.
Raw lines are kept untouched: no parsing happens here.

Usage (Splunk container must be up):
  python3 tools/bots/extract_bots.py \
      --start 2018-08-20T09:45:00Z --end 2018-08-20T11:50:00Z \
      --out data/events.ndjson
Times are UTC. The defaults are the attack window; see check_markers() below.
Run from the repo root. The password is read from SPLUNK_PASSWORD in the
environment, or from the .env file in the current directory (git-ignored).
Standard library only.
"""
import argparse, base64, datetime as dt, json, os, ssl, sys, urllib.parse, urllib.request

# our label  ->  (BOTS sourcetype, role used by the replay containers)
SOURCES = {
    "cisco_asa":        ("cisco:asa",           "firewall"),
    "windows_security": ("WinEventLog:Security", "windows"),
    "linux_auth":       ("linux_secure",         "linux"),
    "apache_access":    ("access_combined",      "web"),
    "sysmon":           ("XmlWinEventLog:Microsoft-Windows-Sysmon/Operational", "endpoint"),
    # cloud identity sources (JSON lines), replayed by sim-cloud
    "azure_signin":     ("ms:aad:signin",        "cloud"),
    "o365":             ("ms:o365:management",   "cloud"),
    "aws_cloudtrail":   ("aws:cloudtrail",       "cloud"),
    # DNS lookups seen by Splunk Stream (JSON lines), replayed by the network sensor sim-sensor
    "dns":              ("stream:dns",           "dns"),
}

def epoch(s):
    return int(dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())

def load_env(path=".env"):
    """Minimal .env reader (KEY=VALUE lines); real environment variables win."""
    if not os.path.exists(path):
        return
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip("\"'"))

def parse_time(v):
    """Epoch seconds from '1534778280.000' or '2018-08-20 15:18:00.000 GMT' etc."""
    v = str(v).strip()
    try:
        return float(v)
    except ValueError:
        pass
    v = v.replace(" GMT", "").replace(" UTC", "").replace("Z", "+00:00")
    d = dt.datetime.fromisoformat(v.replace(" ", "T", 1))
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)   # BOTS is exported in GMT
    return d.timestamp()

def export(base, auth, spl, start, end):
    body = urllib.parse.urlencode({
        "search": spl, "output_mode": "json",
        "earliest_time": start, "latest_time": end,
    }).encode()
    req = urllib.request.Request(base + "/services/search/jobs/export", data=body)
    req.add_header("Authorization", "Basic " + auth)
    ctx = ssl._create_unverified_context()  # Splunk's self-signed cert, local only
    with urllib.request.urlopen(req, context=ctx, timeout=600) as resp:
        for line in resp:
            line = line.strip()
            if not line.startswith(b"{"):
                continue            # skip blank / non-JSON noise lines
            try:
                row = json.loads(line)
            except ValueError:
                continue
            # the export streams preview rows first, then final rows
            if row.get("preview") is not False or "result" not in row:
                continue
            yield row["result"]

# Ground-truth events of the BOTS v3 attack chain that the detection rules must see.
# svcvnc was created on FYODOR-L at 2018-08-20 10:08:17 UTC and added to Administrators.
MARKERS = [
    ("windows_security", "EventCode=4720", "4720 account created (svcvnc)"),
    ("windows_security", "EventCode=4732", "4732 member added to local group (svcvnc -> Administrators)"),
    ("sysmon", "user /add svcvnc", "Sysmon process: net.exe user /add svcvnc"),
    ("azure_signin", "104.207.83.63", "Azure AD sign-in from the attacker's Hong Kong IP"),
    ("aws_cloudtrail", "AKIAJOGCDXJ5NW5PXUPA", "CloudTrail: leaked web_admin access key used"),
    ("dns", "coinhive.com", "DNS lookups of coinhive.com (browser cryptomining, ~13:38)"),
]

def _dns_key(e):
    """(client IP, first name asked, minute) of a stream:dns record, or None for records that are not a
    lookup by a client (Stream's per-interval statistics rows have no query and no src_ip)."""
    try:
        d = json.loads(e["raw"])
    except ValueError:
        return None
    q = d.get("query") or []
    q = [q] if isinstance(q, str) else q
    if not q or not d.get("src_ip"):
        return None
    return d["src_ip"], str(q[0]).lower().rstrip("."), (d.get("timestamp") or e.get("event_time") or "")[:16]

def reduce_dns(events):
    """Keep the first lookup of a name by a client in each minute, as a DNS sensor summarising its traffic
    would: about 22k events for 09:00-16:00 instead of 218k (most are repeats and statistics rows)."""
    out, seen = [], set()
    for e in sorted(events, key=lambda e: e["t"]):
        k = _dns_key(e)
        if k and k not in seen:
            seen.add(k); out.append(e)
    return out

REDUCERS = {"dns": reduce_dns}

def reduce_all(events):
    """Apply each source's reducer (only DNS has one); other sources pass unchanged."""
    out = [e for e in events if e["sourcetype"] not in REDUCERS]
    for label, fn in REDUCERS.items():
        mine = [e for e in events if e["sourcetype"] == label]
        if mine:
            kept = fn(mine)
            print(f"  {label}: kept {len(kept)} of {len(mine)} events after reduction", file=sys.stderr)
            out += kept
    return out

def check_markers(events):
    """Warn loudly if the extracted window misses the known attack events."""
    ok = True
    present = {e["sourcetype"] for e in events}
    for label, needle, what in MARKERS:
        if label not in present:
            continue                      # that source was not extracted this time
        n = sum(1 for e in events if e["sourcetype"] == label and needle in e["raw"])
        print(f"  marker {what}: {n}", file=sys.stderr)
        ok &= n > 0
    if not ok:
        print("  WARNING: attack markers missing -- wrong window or timezone? "
              "Use UTC times with a trailing Z (attack: 2018-08-20 ~10:08 UTC).", file=sys.stderr)
    return ok

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="https://localhost:8089")
    ap.add_argument("--user", default="admin")
    # The BOTS v3 attack window, in UTC (the 'Z' matters). Splunk's web UI shows times in
    # the browser's / user's timezone, so read times there are NOT UTC: convert first.
    ap.add_argument("--start", default="2018-08-20T09:45:00Z")
    ap.add_argument("--end", default="2018-08-20T11:50:00Z")
    ap.add_argument("--cap", type=int, default=100000,
                    help="max events per source (oldest kept; a warning is printed if reached)")
    # 64 KB: Sysmon process events that carry an encoded PowerShell stager are 10-18 KB, and in
    # BOTS v3 every Sysmon event over 8 KB in the attack window is an attack event.
    ap.add_argument("--max-bytes", type=int, default=65536, help="skip larger events")
    ap.add_argument("--out", default="data/events.ndjson")
    a = ap.parse_args()

    load_env()
    pw = os.environ.get("SPLUNK_PASSWORD")
    if not pw:
        sys.exit("Set SPLUNK_PASSWORD in .env (see .env.example) or in the environment.")
    auth = base64.b64encode(f"{a.user}:{pw}".encode()).decode()
    start, end = epoch(a.start), epoch(a.end)

    events, skipped = [], 0
    for label, (bots_st, role) in SOURCES.items():
        spl = (f'search index=botsv3 sourcetype="{bots_st}" '
               f'| sort 0 _time | head {a.cap} | eval t=_time | table t host sourcetype _raw')
        n = 0
        skipped_src = 0
        for r in export(a.url, auth, spl, start, end):
            raw = r.get("_raw", "")
            if not raw or len(raw.encode()) > a.max_bytes:
                skipped += 1
                skipped_src += 1
                continue
            t = parse_time(r.get("t") or r.get("_time"))
            events.append({
                "t": t, "role": role, "sourcetype": label, "host": r.get("host", ""),
                "event_time": dt.datetime.fromtimestamp(t, dt.timezone.utc)
                                .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                "raw": raw,
            })
            n += 1
        print(f"{label:17s} {n:6d} events", file=sys.stderr)
        if n + skipped_src >= a.cap:
            print(f"  WARNING: {label} reached --cap {a.cap}; the END of the window is cut. "
                  f"Raise --cap or shorten the window.", file=sys.stderr)

    events = reduce_all(events)
    events.sort(key=lambda e: e["t"])        # one merged timeline across sources
    check_markers(events)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    print(f"wrote {len(events)} events to {a.out} (skipped {skipped} empty/oversized)",
          file=sys.stderr)

if __name__ == "__main__":
    main()
