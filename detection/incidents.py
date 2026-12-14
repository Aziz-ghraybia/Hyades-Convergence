"""Pass 2 (rule-based escalation) + Incident Aggregator.

Reads the 'alerts' index, groups alerts that concern the same entity (source IP, else host)
and overlap/neighbour in time, decides which groups are worth escalating, scores them with a
transparent formula, and writes 'incidents'. No model scores exist yet: the 'scores' fields
are carried through so model results can feed the same rules later.

Escalate a group when:  >= 2 independent rules fired on the entity   OR   any alert is level high/critical.
  'Independent' = the rule's evidence is not entirely contained in the other rules' evidence,
  so two rules describing the same events never count as corroboration.
Priority score = max level weight (low 1, medium 2, high 3)
                 + 1 if >= 2 independent rules    (corroboration)
                 + 1 if max asset criticality >= 4
                 + 2 if a successful login from the same source followed (compromise indicator), or an
                   account-misuse (UEBA) alert shows the suspicious source succeeding
                 + 1 if online reputation (intel/lookup.py) says an indicator is malicious
                 + 1 if the alerts span 3 ATT&CK tactics, + 2 if 4 or more (kill-chain breadth:
                   execution -> privilege escalation -> persistence -> defense evasion on one host
                   is worse than any single step, whatever the asset's criticality)
Reputation never creates or escalates an incident on its own: it only adjusts the score of a
group already escalated by its own evidence. It is CURRENT reputation, not proof about the event.
Label: >=6 critical, 5 high, 3-4 medium, <=2 low.

  python incidents.py [--dry-run]
"""
import argparse, collections, datetime as dt, hashlib, os
from opensearchpy import OpenSearch
from opensearchpy.helpers import scan, bulk

OS_URL = os.environ.get("OPENSEARCH_URL", "http://opensearch:9200")
SRC_ALERTS, SRC_EVENTS, DST = "alerts", os.environ.get("SOURCE_INDEX", "soc-enriched"), "incidents"
GAP = int(os.environ.get("INCIDENT_GAP_MIN", "30")) * 60
FOLLOWUP = 3600                      # look for a successful login up to 1h after the last alert
WEIGHT = {"low": 1, "medium": 2, "high": 3, "critical": 4}

TEMPLATE = {"index_patterns": ["incidents*"], "template": {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
  "mappings": {"properties": {"@timestamp": {"type": "date"}, "window": {"properties": {"start": {"type": "date"}, "end": {"type": "date"}}},
    "priority": {"properties": {"label": {"type": "keyword"}, "score": {"type": "integer"}}},
    "entity": {"properties": {"key": {"type": "keyword"}, "source_ip": {"type": "ip"}, "host": {"type": "keyword"}}},
    "technique": {"type": "keyword"}, "tactic": {"type": "keyword"}, "ioc": {"type": "keyword"}, "alert_ids": {"type": "keyword"},
    "status": {"type": "keyword"}, "compromise_indicator": {"type": "boolean"}, "corroborated": {"type": "boolean"},
    "rules": {"type": "keyword"}, "reputation": {"properties": {"verdict": {"type": "keyword"}, "checked": {"type": "boolean"}}}}}}}

def t(s): return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()

def entity_key(a):
    e = a.get("entity", {})
    return f"ip:{e['source_ip']}" if e.get("source_ip") else f"host:{e.get('host', 'unknown')}"

def group_alerts(alerts):
    """Merge alerts with the same entity key whose windows are within GAP seconds."""
    by_key = {}
    for a in alerts: by_key.setdefault(entity_key(a), []).append(a)
    groups = []
    for key, items in by_key.items():
        items.sort(key=lambda a: t(a["window"]["start"]))
        cur, end = [items[0]], t(items[0]["window"]["end"])
        for a in items[1:]:
            if t(a["window"]["start"]) - end <= GAP:
                cur.append(a); end = max(end, t(a["window"]["end"]))
            else:
                groups.append((key, cur)); cur, end = [a], t(a["window"]["end"])
        groups.append((key, cur))
    return groups

def uniq(seq):
    seen, out = set(), []
    for x in seq:
        if x not in seen: seen.add(x); out.append(x)
    return out

def label(score):
    return "critical" if score >= 6 else "high" if score == 5 else "medium" if score >= 3 else "low"

def independent_rules(group):
    """Rules that bring evidence of their own. A rule whose events are all already covered
    by the other rules in the group (e.g. an IOC rule firing on exactly the SSH failures the
    brute-force rule caught) re-describes the same events and does not corroborate anything."""
    ev = {}
    for a in group:
        ev.setdefault(a["rule"]["name"], set()).update(a["evidence"]["event_ids"])
    out = []
    for name, ids in ev.items():
        others = set().union(*(v for k, v in ev.items() if k != name))
        if not ids or not ids <= others:
            out.append(name)
    return out

REP_RANK = {"malicious": 3, "suspicious": 2, "benign": 1, "unknown": 0}

def reputation(group):
    """Worst online-reputation verdict among the group's alerts (absent -> 'unknown')."""
    reps = [a.get("intel", {}).get("reputation") for a in group]
    reps = [r for r in reps if r]
    if not reps:
        return {"verdict": "unknown", "reasons": [], "checked": False}
    worst = max(reps, key=lambda r: REP_RANK.get(r.get("verdict"), 0))
    return {"verdict": worst.get("verdict", "unknown"), "reasons": uniq(x for r in reps for x in r.get("reasons", []))[:6],
            "checked": True, "note": worst.get("note")}

def incident_titles(group):
    """One short part per detector: rule titles for rules, one summary for each multi-rule detector."""
    parts, seen = [], set()
    for a in sorted(group, key=lambda a: t(a["window"]["start"])):
        name = a["rule"]["name"]
        if name in seen:
            continue
        seen.add(name)
        if name == "sigmahq":
            rules = uniq(m["title"] for x in group if x["rule"]["name"] == "sigmahq" for m in x.get("matched_rules", []))
            parts.append(f"SigmaHQ: {rules[0]}" + (f" (+{len(rules) - 1} rules)" if len(rules) > 1 else "") if rules else "SigmaHQ")
        elif name == "ueba":
            users = uniq(x["entity"].get("user") for x in group if x["rule"]["name"] == "ueba")
            sig = collections.Counter(k for x in group if x["rule"]["name"] == "ueba" for k in x.get("signals", {}))
            from ueba import strongest
            parts.append(f"Account misuse: {', '.join(u for u in users if u)}"
                         + (f" ({', '.join(k.replace('_', ' ') for k in strongest(sig)[:2])})" if sig else ""))
        elif name == "process_behavior":
            ind = collections.Counter(k for x in group if x["rule"]["name"] == name for k in x.get("indicators", {}))
            parts.append("Suspicious process behavior" + (f" ({', '.join(k for k, _ in ind.most_common(2))})" if ind else ""))
        elif name == "domurls":
            doms = uniq(x.get("domain") for x in sorted(group, key=lambda x: -(x.get("scores") or {}).get("domurls", 0))
                        if x["rule"]["name"] == "domurls")
            parts.append("Suspicious domains looked up: " + ", ".join(doms[:3]) + (f" (+{len(doms) - 3})" if len(doms) > 3 else ""))
        else:
            parts.append(a["rule"]["title"])
    return parts

def event_count(group):
    """Distinct events: evidence seen by several detectors counts once; events an alert counts beyond its
    stored evidence (evidence is capped, the network sensor keeps a sample) are added on top."""
    distinct = {i for a in group for i in a["evidence"]["event_ids"]}
    beyond = sum(max(0, a["event_count"] - len(a["evidence"]["event_ids"])) for a in group)
    return (len(distinct) + beyond) or sum(a["event_count"] for a in group)

def identity_used(group):
    """An account-misuse (UEBA) alert whose suspicious source succeeded: the attacker is in the account."""
    return any(a["rule"]["name"] == "ueba" and a.get("outcomes", {}).get("success", 0) > 0 for a in group)

def build_incident(key, group, compromise=False):
    account_used = identity_used(group)
    compromise = compromise or account_used
    rules = uniq(a["rule"]["name"] for a in group)
    corroborated = len(independent_rules(group)) >= 2
    escalate = corroborated or any(a["rule"]["level"] in ("high", "critical") for a in group)
    if not escalate: return None
    group = sorted(group, key=lambda a: t(a["window"]["start"]))
    crit = max(a.get("max_criticality", 0) for a in group)
    rep = reputation(group)
    tactics = {x for a in group for x in a["rule"].get("tactic", [])}
    breadth = 2 if len(tactics) >= 4 else 1 if len(tactics) == 3 else 0
    top = max(group, key=lambda a: WEIGHT.get(a["rule"]["level"], 1))
    factors = [{"reason": f"highest alert level: {top['rule']['level']} ({top['rule'].get('title', top['rule']['name'])[:80]})",
                "points": WEIGHT.get(top["rule"]["level"], 1)}]
    if corroborated:
        factors.append({"reason": f"corroborated by independent detectors ({', '.join(sorted(independent_rules(group)))})", "points": 1})
    if crit >= 4:
        factors.append({"reason": f"asset criticality {crit} (inventory)", "points": 1})
    if account_used:
        factors.append({"reason": "the suspicious source used the account successfully", "points": 2})
    elif compromise:
        factors.append({"reason": "a successful login from the same source followed", "points": 2})
    if rep["verdict"] == "malicious":
        factors.append({"reason": "threat intel: " + "; ".join(rep.get("reasons", [])[:3]), "points": 1})
    if breadth:
        factors.append({"reason": f"{len(tactics)} ATT&CK tactics ({', '.join(sorted(tactics))})", "points": breadth})
    score = sum(f["points"] for f in factors)
    start, end = group[0]["window"]["start"], max((a["window"]["end"] for a in group), key=t)
    titles = incident_titles(group)
    ents = [a["entity"] for a in group]
    first = lambda f: next((e[f] for e in ents if e.get(f)), None)
    return {
        "incident_id": "INC-" + hashlib.sha1(f"{key}|{start}".encode()).hexdigest()[:10].upper(),
        "@timestamp": start, "status": "new",
        "title": " + ".join(titles) + (" (account used successfully)" if account_used else " (with successful login afterwards)"
                                       if compromise else "") + f" - {key.split(':', 1)[1]}",
        "priority": {"score": score, "label": label(score), "factors": factors},
        "compromise_indicator": compromise,
        "corroborated": corroborated, "rules": rules,
        "reputation": rep,
        "kill_chain_breadth": len(tactics),
        "window": {"start": start, "end": end},
        "entity": {"key": key, **{k: v for k, v in {"source_ip": first("source_ip"), "host": first("host"), "user": first("user")}.items() if v}},
        "technique": uniq(x for a in group for x in a["rule"].get("technique", [])),
        "tactic": uniq(x for a in group for x in a["rule"].get("tactic", [])),
        "ioc": sorted({i for a in group for i in a.get("ioc", [])}),
        "max_criticality": crit,
        # distinct events: when several detectors fire on the same event it is counted once
        "alert_count": len(group), "event_count": event_count(group),
        "alert_ids": [a["alert_id"] for a in group],
        "timeline": [{"time": a["window"]["start"], "rule": a["rule"]["name"], "level": a["rule"]["level"],
                      "events": a["event_count"]} for a in group],
        "evidence": {"event_ids": uniq(i for a in group for i in a["evidence"]["event_ids"])[:100],
                     "sample": uniq(s for a in group for s in a["evidence"]["sample"])[:6]},
        "scores": {},
    }

def build_all(alerts, compromise_lookup=lambda key, start, end: False):
    out = []
    for key, grp in group_alerts(alerts):
        start = min(a["window"]["start"] for a in grp); end = max((a["window"]["end"] for a in grp), key=t)
        inc = build_incident(key, grp, compromise_lookup(key, start, end))
        if inc: out.append(inc)
    return out

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--dry-run", action="store_true"); a = ap.parse_args()
    es = OpenSearch(hosts=[OS_URL])
    alerts = [h["_source"] for h in scan(es, index=SRC_ALERTS, query={"query": {"match_all": {}}})]
    def compromise(key, start, end):
        if not key.startswith("ip:"): return False
        lo = dt.datetime.fromtimestamp(t(start), dt.timezone.utc).isoformat()
        hi = dt.datetime.fromtimestamp(t(end) + FOLLOWUP, dt.timezone.utc).isoformat()
        q = {"query": {"bool": {"filter": [{"term": {"event.action": "ssh_accepted"}}, {"term": {"source.ip": key[3:]}},
                                           {"range": {"@timestamp": {"gte": lo, "lte": hi}}}]}}}
        return es.count(index=SRC_EVENTS, body=q)["count"] > 0
    incs = build_all(alerts, compromise)
    print(f"{len(alerts)} alerts -> {len(incs)} incident(s)")
    print(f"{'id':15}{'priority':10}{'alerts':>7}{'events':>8}  {'techniques':26}title")
    for i in sorted(incs, key=lambda i: -i["priority"]["score"]):
        tech = ",".join(i["technique"])
        tech = tech if len(tech) <= 24 else f"{tech[:17]}..(+{len(i['technique'])})"
        print(f"{i['incident_id']:15}{i['priority']['label']:10}{i['alert_count']:>7}{i['event_count']:>8}  {tech:26}{i['title']}")
    if not a.dry_run:
        es.indices.put_index_template(name="incidents", body=TEMPLATE)
        bulk(es, ({"_index": DST, "_id": i["incident_id"], "_source": i} for i in incs))
        print(f"written to index '{DST}'")

if __name__ == "__main__":
    main()
