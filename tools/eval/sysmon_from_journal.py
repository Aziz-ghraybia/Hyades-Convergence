"""Usage: python3 tools/eval/sysmon_from_journal.py START END OUT.ndjson <bucket>/rawdata/journal.gz ...
(run with the BOTS index folder botsv3_data_set/var/lib/splunk/botsv3/db; pick the db_<latest>_<earliest>_<n>
buckets whose time range overlaps START-END)

Pull Sysmon XML events out of raw BOTS journal.gz files (no Splunk needed).
The time comes from the event's own <TimeCreated SystemTime='...Z'/>, which is UTC.
Writes envelope NDJSON like extract_bots.py: sourcetype, role, host, t, event_time, raw."""
import gzip, json, re, sys, datetime as dt
start, end = (dt.datetime.fromisoformat(x.replace("Z", "+00:00")).timestamp() for x in sys.argv[1:3])
out = open(sys.argv[3], "w"); seen = set(); n = 0
EV = re.compile(rb"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>.*?</Event>", re.S)
for path in sys.argv[4:]:
    data = gzip.open(path).read()
    for m in EV.finditer(data):
        raw = m.group(0)
        if b"Microsoft-Windows-Sysmon/Operational" not in raw: continue
        ts = re.search(rb"SystemTime='([^']+)'", raw); comp = re.search(rb"<Computer>([^<]+)</Computer>", raw)
        if not ts: continue
        t = dt.datetime.fromisoformat(ts.group(1).decode().replace("Z", "+00:00")[:26] + "+00:00" if not ts.group(1).decode().endswith("+00:00") else ts.group(1).decode()).timestamp()
        if not start <= t < end: continue
        key = raw
        if key in seen: continue          # buckets overlap; keep one copy
        seen.add(key)
        s = raw.decode("utf-8", "replace")
        out.write(json.dumps({"sourcetype": "sysmon", "role": "endpoint", "host": comp.group(1).decode() if comp else "",
                              "t": t, "event_time": dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                              "raw": s}) + "\n"); n += 1
print(n, "sysmon events", file=sys.stderr)
