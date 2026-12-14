"""Correlation Pass 1 + Alert Generator.

Rules are standard Sigma YAML (detection rules + event_count correlation rules).
 - pySigma turns each detection rule into a Lucene query on 'soc-enriched'.
 - The engine fetches matching events, groups them by the correlation's group-by
   fields, and applies the timespan/threshold itself (the Lucene backend has no
   native support for Sigma correlations).
 - A detection rule that no correlation references is 'standalone': every match is an alert.
 - Alert IDs are deterministic, so re-running the engine overwrites instead of duplicating.

  python engine.py            evaluate everything, write to the 'alerts' index
  python engine.py --dry-run  evaluate and print a summary, write nothing
"""
import argparse, collections, datetime as dt, glob, hashlib, os, re, sys
import yaml
from opensearchpy import OpenSearch
from opensearchpy.helpers import scan, bulk
from sigma.rule import SigmaRule
from sigma.backends.opensearch import OpensearchLuceneBackend

OS_URL = os.environ.get("OPENSEARCH_URL", "http://opensearch:9200")
SRC = os.environ.get("SOURCE_INDEX", "soc-enriched")
DST = os.environ.get("ALERT_INDEX", "alerts")
RULES_DIR = os.environ.get("RULES_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules"))

from alert_schema import TEMPLATE, make_alert, MAX_EVIDENCE      # the shared alert format

# ------------------------------------------------------------------ rules
def parse_span(s):
    m = re.fullmatch(r"(\d+)\s*([smhd])", str(s).strip())
    if not m: raise ValueError(f"bad timespan {s!r}")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]

def load_rules(rules_dir=RULES_DIR):
    """-> list of dicts: {meta, query, group_by, span, gte}. Standalone rules get group_by=None."""
    backend = OpensearchLuceneBackend()
    base, corr = {}, []
    for path in sorted(glob.glob(os.path.join(rules_dir, "*.yml"))):
        with open(path) as f:
            for d in yaml.safe_load_all(f):
                if not d: continue
                if "correlation" in d:
                    corr.append(d)
                else:
                    base[d["name"]] = d
    referenced, out = set(), []
    def meta(d):
        tags = [str(t) for t in d.get("tags", [])]
        tech = [t.split(".", 1)[1].upper() for t in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t.lower())]
        tact = [t.split(".", 1)[1] for t in tags if t.startswith("attack.") and t not in [f"attack.{x.lower()}" for x in tech]]
        return {"id": d["id"], "name": d["name"], "title": d["title"], "level": d.get("level", "medium"),
                "description": d.get("description", ""), "technique": tech, "tactic": tact}
    def query_of(d):
        q = backend.convert_rule(SigmaRule.from_dict(d))
        if len(q) != 1: raise ValueError(f"rule {d['name']} produced {len(q)} queries")
        return q[0]
    for c in corr:
        spec = c["correlation"]
        ctype = spec["type"]
        if ctype not in ("event_count", "value_count"): raise ValueError("only event_count and value_count correlations are supported")
        ops = dict(spec["condition"])
        field = ops.pop("field", None)
        if list(ops) != ["gte"]: raise ValueError("only 'gte' conditions are supported")
        if ctype == "value_count" and not field: raise ValueError("value_count needs condition.field")
        for ref in spec["rules"]:
            referenced.add(ref)
            out.append({"meta": meta(c), "base": base[ref]["name"], "query": query_of(base[ref]),
                        "group_by": spec["group-by"], "span": parse_span(spec["timespan"]), "gte": int(ops["gte"]),
                        "type": ctype, "field": field})
    for name, d in base.items():
        if name not in referenced:
            out.append({"meta": meta(d), "base": name, "query": query_of(d), "group_by": None, "span": 0, "gte": 1,
                        "type": "event_count", "field": None})
    return out

# ------------------------------------------------------------------ evaluation (pure, unit-tested)
def get(src, path):
    cur = src
    for k in path.split("."):
        if not isinstance(cur, dict) or k not in cur: return None
        cur = cur[k]
    return cur

def ts(src):
    return dt.datetime.fromisoformat(src["@timestamp"].replace("Z", "+00:00")).timestamp()

def bursts(times, span):
    """Split sorted indexes into bursts (gap > span starts a new one)."""
    cur = [0]
    for i in range(1, len(times)):
        if times[i] - times[i - 1] > span:
            yield cur; cur = []
        cur.append(i)
    yield cur

def window_hit(times, vals, span, gte, distinct=False):
    """Is there a window of 'span' seconds with >= gte events (or >= gte DISTINCT values if distinct)?"""
    cnt, j = collections.Counter(), 0
    for i in range(len(times)):
        cnt[vals[i]] += 1
        while times[i] - times[j] > span:
            cnt[vals[j]] -= 1
            if cnt[vals[j]] == 0: del cnt[vals[j]]
            j += 1
        if (len(cnt) if distinct else i - j + 1) >= gte: return True
    return False

def top(values):
    vals = [v for v in values if v]
    return collections.Counter(vals).most_common(1)[0][0] if vals else None

def evaluate(rule, hits):
    """hits: list of OpenSearch hits ({_id, _source}). -> list of alert dicts."""
    groups = collections.defaultdict(list)
    for h in hits:
        s = h["_source"]
        if rule["group_by"] is None:
            key = (h["_id"],)
        else:
            key = tuple(get(s, f) for f in rule["group_by"])
            if any(k is None for k in key): continue
        groups[key].append(h)
    alerts = []
    for key, evs in groups.items():
        distinct = rule.get("type") == "value_count"
        if distinct:     # events lacking the counted field cannot contribute
            evs = [h for h in evs if get(h["_source"], rule["field"]) is not None]
        evs.sort(key=lambda h: ts(h["_source"]))
        times = [ts(h["_source"]) for h in evs]
        vals = [get(h["_source"], rule["field"]) if distinct else None for h in evs]
        for idx in bursts(times, rule["span"]):
            if len(idx) < rule["gte"] or not window_hit([times[i] for i in idx], [vals[i] for i in idx],
                                                        rule["span"], rule["gte"], distinct): continue
            burst = [evs[i] for i in idx]
            srcs = [h["_source"] for h in burst]
            first, last = srcs[0], srcs[-1]
            ioc = sorted({m["indicator"] for s in srcs for m in get(s, "threat.matches") or []})
            hint = top([get(s, "threat.technique_hint.technique") for s in srcs])
            techs = list(rule["meta"]["technique"]) or ([hint] if hint else [])
            extra = {"group": dict(zip(rule["group_by"] or ["event"], [str(k) for k in key]))}
            if distinct:
                extra["distinct"] = {"field": rule["field"], "count": len({vals[i] for i in idx}),
                                     "sample": sorted({str(vals[i]) for i in idx})[:20]}
            alerts.append(make_alert(
                "sigma-rules",
                {**{k: rule["meta"][k] for k in ("id", "name", "title", "level", "description", "tactic")}, "technique": techs},
                [(h["_id"], h["_source"]) for h in burst],
                {"host": top([get(s, "host.name") for s in srcs]), "user": top([get(s, "user.name") for s in srcs]),
                 "actor": top([get(s, "winlog.actor.user") for s in srcs]),
                 "source_ip": top([get(s, "source.ip") for s in srcs])},
                ioc=ioc, extra=extra))
    return alerts

# ------------------------------------------------------------------ main
FIELDS = ["@timestamp", "host.name", "user.name", "winlog.actor.user", "source.ip", "destination.ip", "destination.port", "asset.max_criticality",
          "threat.matches", "threat.technique_hint", "event.original"]

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--dry-run", action="store_true"); a = ap.parse_args()
    es = OpenSearch(hosts=[OS_URL])
    rules = load_rules()
    print(f"{len(rules)} rule(s) loaded from {RULES_DIR}")
    if not a.dry_run:
        es.indices.put_index_template(name="alerts", body=TEMPLATE)
    total = 0
    print(f"{'rule':24} {'matched events':>14} {'alerts':>7}")
    for r in rules:
        q = {"query": {"query_string": {"query": r["query"], "default_operator": "AND"}}, "_source": FIELDS}
        hits = list(scan(es, index=SRC, query=q))
        alerts = evaluate(r, hits)
        print(f"{r['meta']['name']:24} {len(hits):>14} {len(alerts):>7}")
        total += len(alerts)
        if alerts and not a.dry_run:
            bulk(es, ({"_index": DST, "_id": al["alert_id"], "_source": al} for al in alerts))
    print(f"total alerts: {total}" + (" (dry run, nothing written)" if a.dry_run else f" -> index '{DST}'"))

if __name__ == "__main__":
    main()
