"""Evaluate detection/process_model.py on real BOTS v3 Sysmon data, per process event.

  python3 tools/eval/eval_process_model.py <repo> <attack.ndjson> <attack_guids.json> <holdout.ndjson> <holdout_guids.json>

Labels come from tools/eval/label_attack_tree.py (descendants of encoded-PowerShell launches)."""
import sys, json, os, collections
R = sys.argv[1]; sys.path[:0] = [R, os.path.join(R, "enrichment"), os.path.join(R, "detection")]
from tests.test_parsers import load_parsers
from enrich import Context, enrich_record
import process_model as M
P = load_parsers()["sysmon"]; ctx = Context(os.path.join(R, "enrichment", "data"))
def load(path, guids):
    mal = set(json.load(open(guids))); docs = []
    for i, l in enumerate(open(path)):
        e = json.loads(l); m = P.match(e["raw"])
        if not m or m.group("event_code") != "1": continue
        d = enrich_record({"sourcetype": "sysmon", "host": e["host"], "event_time": e["event_time"], "raw": e["raw"], **m.groupdict()}, ctx)
        d["_label"] = int(d["process"]["entity_id"] in mal); docs.append((f"ev{i}", d))
    return docs
def report(name, docs):
    alerts, res = M.run(docs)
    y = [d["_label"] for _, d, _, _ in res]; p = [int(s >= M.FLAG) for _, _, s, _ in res]
    tp = sum(a and b for a, b in zip(y, p)); fp = sum(b and not a for a, b in zip(y, p)); fn = sum(a and not b for a, b in zip(y, p)); tn = len(y) - tp - fp - fn
    pr = tp / (tp + fp) if tp + fp else 0; rc = tp / (tp + fn) if tp + fn else float("nan")
    print(f"== {name}: {len(y)} process events, {sum(y)} attack | flagged {sum(p)} | TP {tp} FP {fp} FN {fn} | "
          f"precision {pr:.3f} recall {rc:.3f} FPR {fp/(fp+tn):.4f}")
    by = collections.Counter((h, lbl) for (_, d, s, hs) in res for h in hs for lbl in [d["_label"]] if s >= M.FLAG)
    for h in M.INDICATOR_INFO: 
        if by[(h,1)] or by[(h,0)]: print(f"   {h:30} attack {by[(h,1)]:3}  benign {by[(h,0)]:3}")
    print("   false positives:"); [print("     ", d["host"]["name"][:10], d["process"]["name"], "<-", d["process"].get("parent",{}).get("name"), hs, (d["process"].get("command_line") or "")[:90]) for _, d, s, hs in res if s >= M.FLAG and not d["_label"]]
    print("   missed attack events:"); miss = collections.Counter(d["process"]["name"] for _, d, s, hs in res if s < M.FLAG and d["_label"]); print("     ", dict(miss))
    print("   alerts:"); [print(f"      {a['rule']['level']:6} {a['entity']['host'][:10]} {a['window']['start'][11:19]}-{a['window']['end'][11:19]} events={a['event_count']:3} attack_events={sum(1 for i in a['evidence']['event_ids'] if dict(docs)[i]['_label'])} obs={a['observables']} {a['rule']['technique']}") for a in sorted(alerts, key=lambda a: a['window']['start'])]
report("attack window 09:45-11:50 (dev: indicators chosen knowing this attack)", load(sys.argv[2], sys.argv[3]))
report("held-out 09:00-09:45 + 11:50-15:30", load(sys.argv[4], sys.argv[5]))
