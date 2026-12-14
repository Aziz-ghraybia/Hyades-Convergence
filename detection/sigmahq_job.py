"""SigmaHQ signal: curated community Sigma rules on Sysmon process events.

Reads Sysmon process creations (event.dataset=sysmon, event.code=1) from soc-enriched, evaluates the
rules in detection/sigmahq/rules/ in memory (sigma_inmem.py) on the ORIGINAL Sysmon field names
(winlog.event_data), and writes one alert per host and time window to 'alerts'. All SigmaHQ matches
on a host form ONE signal ("sigmahq"); the alert lists which rules matched, with level and ATT&CK.
Pass 2 then sees three independent views of a Windows host: Windows Security rules, the
process-behavior model, and SigmaHQ.

The rule set and how it was chosen: detection/sigmahq/SELECTION.md.

  python sigmahq_job.py            evaluate, write alerts
  python sigmahq_job.py --dry-run  evaluate and print, write nothing
"""
import argparse, collections, datetime as dt, os
from alert_schema import make_alert, TEMPLATE
from sigma_inmem import load_rules, LEVELS

RULES_DIR = os.environ.get("SIGMAHQ_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "sigmahq", "rules"))
GAP = 30 * 60

def _t(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()

def evaluate(rules, docs):
    """docs: [(id, doc)] -> [(id, doc, [rules that matched])] for matched events only."""
    out = []
    for i, d in docs:
        fields = d.get("winlog", {}).get("event_data") or {}
        raw = d.get("event", {}).get("original") or ""
        hit = [r for r in rules if r.matches(fields, raw)]
        if hit:
            out.append((i, d, hit))
    return out

def build_alerts(matched):
    by_host = collections.defaultdict(list)
    for x in matched:
        by_host[x[1].get("host", {}).get("name", "unknown")].append(x)
    alerts = []
    for host, items in by_host.items():
        items.sort(key=lambda x: _t(x[1]["@timestamp"]))
        groups, cur = [], [items[0]]
        for x in items[1:]:
            if _t(x[1]["@timestamp"]) - _t(cur[-1][1]["@timestamp"]) <= GAP:
                cur.append(x)
            else:
                groups.append(cur)
                cur = [x]
        groups.append(cur)
        for g in groups:
            per_rule = collections.OrderedDict()
            for _, _, rs in g:
                for r in rs:
                    per_rule.setdefault(r.id, {"id": r.id, "title": r.title, "level": r.level, "events": 0,
                                               "technique": r.techniques})["events"] += 1
            matched_rules = sorted(per_rule.values(), key=lambda m: (-LEVELS.get(m["level"], 2), -m["events"]))
            top = max(LEVELS.get(m["level"], 2) for m in matched_rules)
            level = {4: "critical", 3: "high"}.get(top, "medium")
            start, end = g[0][1]["@timestamp"], g[-1][1]["@timestamp"]
            users = collections.Counter(x[1].get("user", {}).get("name") for x in g if x[1].get("user", {}).get("name"))
            rules_used = [r for _, _, rs in g for r in rs]
            alerts.append(make_alert(
                "sigmahq",
                {"id": "sigmahq", "name": "sigmahq",
                 "title": "SigmaHQ: " + "; ".join(m["title"] for m in matched_rules[:3])
                          + (f" (+{len(matched_rules) - 3} more)" if len(matched_rules) > 3 else ""),
                 "level": level,
                 "technique": [t for r in rules_used for t in r.techniques],
                 "tactic": [t for r in rules_used for t in r.tactics]},
                [(x[0], x[1]) for x in g],
                {"host": host, "user": users.most_common(1)[0][0] if users else None},
                ioc=[m["indicator"] for x in g for m in x[1].get("threat", {}).get("matches", [])],
                observables=[e["value"] for x in g for e in x[1].get("threat", {}).get("extracted", [])
                             if e["type"] in ("ip", "domain")],
                scores={"sigmahq_rules": len(matched_rules)},
                extra={"matched_rules": matched_rules},
                sample=[x[1].get("process", {}).get("command_line") or "" for x in g]))
    return alerts

def main():
    from opensearchpy import OpenSearch
    from opensearchpy.helpers import scan, bulk
    ap = argparse.ArgumentParser(); ap.add_argument("--dry-run", action="store_true"); a = ap.parse_args()
    rules, skipped = load_rules(RULES_DIR)
    print(f"{len(rules)} SigmaHQ rule(s) loaded from {RULES_DIR}" + (f", {len(skipped)} skipped" if skipped else ""))
    es = OpenSearch(hosts=[os.environ.get("OPENSEARCH_URL", "http://opensearch:9200")])
    q = {"query": {"bool": {"filter": [{"term": {"event.dataset": "sysmon"}}, {"term": {"event.code": "1"}}]}}}
    docs = [(h["_id"], h["_source"]) for h in scan(es, index=os.environ.get("SOURCE_INDEX", "soc-enriched"), query=q)]
    if docs and not any(d.get("winlog", {}).get("event_data") for _, d in docs[:50]):
        raise SystemExit("Sysmon documents have no winlog.event_data: rebuild enrichment and re-enrich "
                         "(docs/RUNBOOK.md, 'Adding SigmaHQ').")
    matched = evaluate(rules, docs)
    alerts = build_alerts(matched) if matched else []
    print(f"{len(docs)} process events, {len(matched)} matched, {len(alerts)} alert(s)")
    for al in sorted(alerts, key=lambda a: a["window"]["start"]):
        print(f"  {al['rule']['level']:8} {al['entity']['host']:22} {al['event_count']:>4} events  "
              f"{len(al['matched_rules'])} rule(s): {', '.join(m['title'] for m in al['matched_rules'][:2])}")
    if alerts and not a.dry_run:
        es.indices.put_index_template(name="alerts", body=TEMPLATE)
        bulk(es, ({"_index": "alerts", "_id": al["alert_id"], "_source": al} for al in alerts))
        print("written to 'alerts'")

if __name__ == "__main__":
    main()
