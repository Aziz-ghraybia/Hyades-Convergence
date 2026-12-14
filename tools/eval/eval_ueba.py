"""Evaluate the UEBA detector (detection/ueba.py) on BOTS v3 identity events against published ground truth.

  python3 tools/bots/extract_from_journal.py --start 2018-08-20T09:00:00Z --end 2018-08-20T16:00:00Z \
      --only azure_signin o365 aws_cloudtrail cisco_asa linux_auth --out identity_day.ndjson
  python3 tools/eval/eval_ueba.py identity_day.ndjson [--incidents]

Every event goes through the real parser and enrichment. Units: (user, source IP) pairs, events, alerts.
Labels: tools/eval/ueba_ground_truth.json (attack and probable attacker IPs, with sources).
The detector's rules were designed on this same day (BOTS has one day): a development result.
"""
import collections, hashlib, json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "enrichment"), os.path.join(ROOT, "detection")]
from tests.test_parsers import load_parsers
from enrich import Context, enrich_record
import ueba, incidents
from alert_schema import validate

def load(path):
    P = load_parsers(); ctx = Context(os.path.join(ROOT, "enrichment", "data")); out = []
    for line in open(path):
        e = json.loads(line); lab = e["sourcetype"]
        if lab not in ueba.DATASETS or (lab == "cisco_asa" and "User" not in e["raw"]):
            continue                                       # firewall lines without a user cannot be identity events
        m = P[lab].match(e["raw"]) if lab in P else None
        rec = {"sourcetype": lab, "host": e["host"], "event_time": e["event_time"], "raw": e["raw"],
               **({k: v for k, v in m.groupdict().items() if v} if m else {})}
        eid = hashlib.sha1(f"{lab}|{e['host']}|{e['event_time']}|{e['raw']}".encode()).hexdigest()[:24]
        out.append((eid, enrich_record(rec, ctx)))
    return out

def main(path, show_incidents=False):
    gt = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ueba_ground_truth.json")))
    attack, probable = set(gt["attack"]), set(gt["probable"])
    label = lambda ip: "attack" if ip in attack else "probable" if ip in probable else "other"
    alerts, scored = ueba.run(load(path))
    assert all(not validate(a) for a in alerts), "invalid alert"
    pairs = collections.defaultdict(lambda: {"events": 0, "alerted": False})
    for _, d, *_ in scored:
        pairs[(d["user"]["name"], d["source"]["ip"])]["events"] += 1
    in_alert = set()
    for a in alerts:
        pairs[(a["entity"]["user"], a["entity"]["source_ip"])]["alerted"] = True
        in_alert.update(a["evidence"]["event_ids"])
    ev = collections.Counter((label(d["source"]["ip"]), eid in in_alert or None) for eid, d, *_ in scored)
    print(f"{len(scored)} identity events, {len(pairs)} (user, IP) pairs, {len(alerts)} alerts\n")
    print(f"{'':10}{'pairs':>7}{'alerted':>9}{'events':>8}")
    for lab in ("attack", "probable", "other"):
        ps = [p for k, p in pairs.items() if label(k[1]) == lab]
        print(f"{lab:10}{len(ps):>7}{sum(p['alerted'] for p in ps):>9}{sum(p['events'] for p in ps):>8}")
    al = collections.Counter(label(a["entity"]["source_ip"]) for a in alerts)
    print(f"\nalerts on attack sources {al['attack']}, probable {al['probable']}, other {al['other']}"
          f"  -> alert precision {((al['attack'] + al['probable']) / len(alerts)) if alerts else 0:.2f}"
          f" (attack only: {al['attack'] / len(alerts) if alerts else 0:.2f})")
    print("\nmissed attack/probable pairs:", [(k, p["events"]) for k, p in pairs.items() if label(k[1]) != "other" and not p["alerted"]])
    print(f"\n{'level':9}{'time':10}{'user':14}{'source IP':18}{'events':>7}  {'label':9}signals")
    for a in sorted(alerts, key=lambda a: a["@timestamp"]):
        print(f"{a['rule']['level']:9}{a['@timestamp'][11:19]:10}{a['entity']['user']:14}{a['entity']['source_ip']:18}"
              f"{a['event_count']:>7}  {label(a['entity']['source_ip']):9}{', '.join(ueba.strongest(a['signals']))}")
    if show_incidents:
        print()
        for i in sorted(incidents.build_all(alerts), key=lambda i: -i["priority"]["score"]):
            print(f"{i['priority']['label']:9}{label(i['entity'].get('source_ip')):9}{i['title']}")

if __name__ == "__main__":
    main(sys.argv[1], "--incidents" in sys.argv)
