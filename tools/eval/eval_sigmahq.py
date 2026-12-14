"""Evaluate the SigmaHQ signal, the process model, and both together, on real BOTS Sysmon, per event.

  python3 tools/eval/eval_sigmahq.py <repo> <attack.ndjson> <attack_guids.json> <eval2.ndjson> <eval2_guids.json>

Runs the real pipeline path: Fluent Bit parser regex -> enrichment -> detection jobs."""
import sys, json, os, collections
R = sys.argv[1]; sys.path[:0] = [R, os.path.join(R, "enrichment"), os.path.join(R, "detection")]
from tests.test_parsers import load_parsers
from enrich import Context, enrich_record
import process_model as M, sigmahq_job as H
from sigma_inmem import load_rules
P = load_parsers()["sysmon"]; ctx = Context(os.path.join(R, "enrichment", "data"))
rules, _ = load_rules(H.RULES_DIR)
def load(path, guids):
    mal = set(json.load(open(guids))); docs = []
    for i, l in enumerate(open(path)):
        e = json.loads(l); m = P.match(e["raw"])
        if not m or m.group("event_code") != "1": continue
        d = enrich_record({"sourcetype": "sysmon", "host": e["host"], "event_time": e["event_time"], "raw": e["raw"], **m.groupdict()}, ctx)
        d["_label"] = int(d["process"]["entity_id"] in mal); docs.append((f"ev{i}", d))
    return docs
def metrics(name, y, p):
    tp = sum(a and b for a, b in zip(y, p)); fp = sum(b and not a for a, b in zip(y, p)); fn = sum(a and not b for a, b in zip(y, p))
    n_ben = len(y) - sum(y)
    pr = tp / (tp + fp) if tp + fp else 0; rc = tp / (tp + fn) if tp + fn else 0
    print(f"   {name:26} TP {tp:3}  FP {fp:3}  FN {fn:3}  precision {pr:.3f}  recall {rc:.3f}  FPR {fp/n_ben:.4f}")
def report(name, docs):
    y = [d["_label"] for _, d in docs]
    _, res = M.run(docs); pm = [int(s >= M.FLAG) for _, _, s, _ in res]
    matched = {i for i, _, _ in H.evaluate(rules, docs)}; sh = [int(i in matched) for i, _ in docs]
    print(f"== {name}: {len(docs)} process events, {sum(y)} attack")
    metrics("SigmaHQ (curated)", y, sh); metrics("process model", y, pm); metrics("either (union)", y, [a or b for a, b in zip(sh, pm)])
    both = sum(1 for a, b, l in zip(sh, pm, y) if a and b and l)
    print(f"   attack events seen by both: {both}; only SigmaHQ: {sum(1 for a,b,l in zip(sh,pm,y) if a and not b and l)}; only model: {sum(1 for a,b,l in zip(sh,pm,y) if b and not a and l)}")
    alerts = H.build_alerts(H.evaluate(rules, docs))
    for a in sorted(alerts, key=lambda a: a["window"]["start"]):
        lab = sum(1 for i in a["evidence"]["event_ids"] if dict(docs)[i]["_label"])
        print(f"   alert {a['rule']['level']:8} {a['entity']['host'][:10]} {a['window']['start'][11:19]} events={a['event_count']:2} attack={lab:2}  {', '.join(m['title'] for m in a['matched_rules'][:3])[:110]}")
report("attack window 09:45-11:50", load(sys.argv[2], sys.argv[3]))
report("afternoon 11:50-15:30 (untouched)", load(sys.argv[4], sys.argv[5]))
