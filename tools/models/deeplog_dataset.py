"""Build the DeepLog dataset from a BOTS extract (Sysmon + Windows Security): every event goes through the
real parser and enrichment, gets its log key (detection/deeplog.log_key) and an attack label.

  python3 tools/bots/extract_from_journal.py --start 2018-08-20T00:00:00Z --end 2018-08-21T00:00:00Z \
      --only sysmon windows_security --out day.ndjson
  python3 tools/eval/label_attack_tree.py day.ndjson attack_guids.json
  python3 tools/models/deeplog_dataset.py day.ndjson attack_guids.json dataset.ndjson

Labels:
  Sysmon      attack if the event's ProcessGuid is in the attack process tree
  Windows     attack if its process is an attack process: Windows process instances run from 4688 to
              4689 per (host, pid), and a 4688 is matched to the Sysmon creation with the same host and
              pid within 2 s; or it is an account change about svcvnc
Everything else is labelled benign (an attacker action outside the encoded-PowerShell tree is missed).
"""
import collections, datetime as dt, json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "enrichment"), os.path.dirname(os.path.abspath(__file__))]
from tests.test_parsers import load_parsers
from enrich import Context, enrich_record
from deeplog import log_key

def ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()

IAM = {"4720", "4722", "4724", "4725", "4726", "4728", "4732", "4738", "4756"}

def main(src, guids_path, out):
    P = load_parsers(); ctx = Context(os.path.join(ROOT, "enrichment", "data"))
    attack = set(json.load(open(guids_path)))
    rows = []
    for line in open(src):
        e = json.loads(line); lab = e["sourcetype"]
        m = P[lab].match(e["raw"])
        d = enrich_record({"sourcetype": lab, "host": e["host"], "event_time": e["event_time"], "raw": e["raw"],
                           **({k: v for k, v in m.groupdict().items() if v} if m else {})}, ctx)
        key = log_key(d)
        if key is None:
            continue
        p = d.get("process", {})
        rows.append({"t": d["@timestamp"], "host": d["host"]["name"].split(".")[0].upper(), "key": key,
                     "guid": p.get("entity_id"), "pid": p.get("pid"), "user": d.get("user", {}).get("name"),
                     "code": d["event"]["code"], "src": lab})
    rows.sort(key=lambda r: r["t"])
    # Windows process instances: 4688 (start) .. 4689 (exit) per (host, pid). A 4688 is an attack process
    # if a Sysmon creation of an attack ProcessGuid has the same host and pid within 2 seconds.
    sys_starts = collections.defaultdict(list)
    for r in rows:
        if r["src"] == "sysmon" and r["code"] == "1" and r["pid"] is not None:
            sys_starts[(r["host"], r["pid"])].append((ts(r["t"]), r["guid"] in attack))
    inst = collections.defaultdict(list)          # (host, pid) -> [[start, end, is_attack]]
    for r in rows:
        if r["src"] != "windows_security" or r["pid"] is None:
            continue
        k = (r["host"], r["pid"])
        if r["code"] == "4688":
            hit = any(a for s, a in sys_starts.get(k, []) if abs(s - ts(r["t"])) <= 2)
            inst[k].append([ts(r["t"]), None, hit])
        elif r["code"] == "4689" and inst[k] and inst[k][-1][1] is None:
            inst[k][-1][1] = ts(r["t"])
    def win_attack(r):
        if r["code"] in IAM and (r["user"] or "").lower() == "svcvnc":
            return True
        t = ts(r["t"])
        for s, e, a in reversed(inst.get((r["host"], r["pid"]), [])):
            if s <= t + 1:
                return a and (e is None or t <= e + 1)
        return False
    def win_session(r):
        if r["pid"] is None:
            return f"{r['host']}:host"
        t = ts(r["t"])
        for s, e, a in reversed(inst.get((r["host"], r["pid"]), [])):
            if s <= t + 1 and (e is None or t <= e + 1):
                return f"{r['host']}:{r['pid']}:{int(s)}"
        return f"{r['host']}:{r['pid']}:?"
    n = collections.Counter()
    with open(out, "w") as f:
        for r in rows:
            r["label"] = int(r["guid"] in attack) if r["src"] == "sysmon" else int(win_attack(r))
            r["session"] = (r["guid"] or f"{r['host']}:host") if r["src"] == "sysmon" else win_session(r)
            n[(r["src"], r["label"])] += 1
            f.write(json.dumps({k: r[k] for k in ("t", "host", "session", "key", "label")}) + "\n")
    print(f"{len(rows)} events -> {out}")
    for (s, l), c in sorted(n.items()):
        print(f"  {s:17} {'attack' if l else 'benign':7} {c}")

if __name__ == "__main__":
    main(*sys.argv[1:4])
