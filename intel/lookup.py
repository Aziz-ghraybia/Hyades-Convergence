"""Tier 2 of the hybrid intel design: online reputation for alert entities only.

Runs between detection and incidents:
  engine.py + process_model.py (alerts) -> lookup.py (alerts get 'intel') -> incidents.py

Only alerts trigger lookups (a few dozen indicators, not tens of thousands of events), and
only for PUBLIC indicators: the source IP of the alert and the IOCs it matched. Private IPs,
hostnames, user names and internal domains never leave (common.shareable).

INTEL_MODE (in .env):
  off    no lookups, alerts unchanged
  cache  only answers already in the local cache (no traffic; default, and for the demo)
  live   cache first; ask the providers for missing or expired answers within their quotas

Every answer is cached in OpenSearch 'intel-cache' (provider + indicator), and every request
that leaves the network is written to 'intel-audit' (what, to whom, when, result). Quotas are
counted from the audit log, so they hold across runs. Failures never stop the run: the
provider is marked unavailable / quota_exhausted for that indicator.

The reputation is CURRENT reputation, looked up today. For 2018 BOTS traffic it says what the
address looks like now, not what it was then; alerts and incidents carry that note.

  python lookup.py                 enrich all alerts
  python lookup.py --dry-run       show what would be looked up, send nothing, write nothing
  python lookup.py --check 1.2.3.4 look up one indicator, alerts untouched
  python lookup.py --test          connectivity test: each provider's key, HTTP status, latency, reason
"""
import argparse, collections, datetime as dt, hashlib, os, sys, time
from common import http_get, iso, kind_of, now, shareable
import providers as P

OS_URL = os.environ.get("OPENSEARCH_URL", "http://opensearch:9200")
MODE = os.environ.get("INTEL_MODE", "cache").lower()
ALERTS, CACHE, AUDIT = "alerts", "intel-cache", "intel-audit"
NOTE = "current reputation at lookup time, not evidence about the event time"

TEMPLATES = {
    CACHE: {"index_patterns": [CACHE], "template": {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {"properties": {"provider": {"type": "keyword"}, "indicator": {"type": "keyword"},
                                        "fetched_at": {"type": "date"}, "verdict": {"type": "keyword"},
                                        "summary": {"type": "object", "enabled": False}}}}},
    AUDIT: {"index_patterns": [AUDIT], "template": {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {"properties": {"@timestamp": {"type": "date"}, "provider": {"type": "keyword"},
                                        "indicator": {"type": "keyword"}, "kind": {"type": "keyword"},
                                        "host": {"type": "keyword"}, "status": {"type": "keyword"},
                                        "run_id": {"type": "keyword"}}}}},
}

# ---------------------------------------------------------------- storage
class OpenSearchStore:
    def __init__(self, es):
        self.es = es
        for name, body in TEMPLATES.items():
            es.indices.put_index_template(name=name, body=body)
    def get(self, provider, ind):
        from opensearchpy.exceptions import NotFoundError
        try:
            return self.es.get(index=CACHE, id=f"{provider}:{ind}")["_source"]
        except NotFoundError:
            return None
    def put(self, provider, ind, doc):
        self.es.index(index=CACHE, id=f"{provider}:{ind}", body=doc)
    def audit(self, entry):
        self.es.index(index=AUDIT, body=entry)
    def used(self, provider, since):
        self.es.indices.refresh(index=AUDIT, ignore_unavailable=True)
        q = {"query": {"bool": {"filter": [{"term": {"provider": provider}}, {"range": {"@timestamp": {"gte": iso(since)}}}]}}}
        try:
            return self.es.count(index=AUDIT, body=q)["count"]
        except Exception:
            return 0

class MemoryStore:
    """Same interface, in memory: used by the tests and by --check without OpenSearch."""
    def __init__(self):
        self.cache, self.log = {}, []
    def get(self, provider, ind):
        return self.cache.get((provider, ind))
    def put(self, provider, ind, doc):
        self.cache[(provider, ind)] = doc
    def audit(self, entry):
        self.log.append(entry)
    def used(self, provider, since):
        return sum(1 for e in self.log if e["provider"] == provider and e["@timestamp"] >= iso(since))

# ---------------------------------------------------------------- lookups
class Looker:
    def __init__(self, store, mode=MODE, provs=None, fetch=http_get, sleep=time.sleep, clock=now):
        self.store, self.mode, self.fetch, self.sleep, self.clock = store, mode, fetch, sleep, clock
        self.provs = [p for p in (provs if provs is not None else P.selected()) if p.enabled()]
        self.last_call, self.sent = {}, collections.Counter()
        self.run_id = hashlib.sha1(iso(clock()).encode()).hexdigest()[:10]

    def lookup(self, ind):
        """indicator -> {provider: summary with 'source' (cache|live|stale-cache) or 'status'}."""
        kind = kind_of(ind)
        if not shareable(ind):                       # privacy guard: never sent, never cached
            return {}
        out = {}
        for p in self.provs:
            if kind not in p.kinds:
                continue
            cached = self.store.get(p.name, ind)
            fresh = cached and (self.clock().timestamp() - _ts(cached["fetched_at"]) < p.ttl)
            if cached and (fresh or self.mode != "live"):
                out[p.name] = {**cached["summary"], "fetched_at": cached["fetched_at"],
                               "source": "cache" if fresh else "stale-cache"}
                continue
            if self.mode != "live":
                continue
            if self.store.used(p.name, self.clock() - dt.timedelta(seconds=p.period)) >= p.limit:
                out[p.name] = {"status": "quota_exhausted"}
                continue
            wait = p.min_interval - (time.monotonic() - self.last_call.get(p.name, -1e9))
            if wait > 0:
                self.sleep(wait)
            url, headers = p.request(ind, kind)
            entry = {"@timestamp": iso(self.clock()), "provider": p.name, "indicator": ind, "kind": kind,
                     "host": url.split("/")[2], "run_id": self.run_id}
            try:
                status, body = self.fetch(url, headers, 30)
                self.last_call[p.name] = time.monotonic()
                summary = p.parse(status, body, kind)
                entry["status"] = str(status)
            except Exception as e:                   # network down, 401, 429 ... : fail open
                self.last_call[p.name] = time.monotonic()
                entry["status"] = "error"; entry["error"] = str(e)[:200]
                self.store.audit(entry); self.sent[p.name] += 1
                out[p.name] = {"status": "quota_exhausted" if "429" in str(e) else "unavailable"}
                continue
            self.store.audit(entry); self.sent[p.name] += 1
            doc = {"provider": p.name, "indicator": ind, "fetched_at": iso(self.clock()),
                   "verdict": summary["verdict"], "summary": summary}
            self.store.put(p.name, ind, doc)
            out[p.name] = {**summary, "fetched_at": doc["fetched_at"], "source": "live"}
        return out

def _ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()

# ---------------------------------------------------------------- verdicts
RANK = {"malicious": 3, "suspicious": 2, "benign": 1, "unknown": 0}

def combine(results):
    """[{indicator, provider, verdict, ...}] -> overall reputation with the reasons behind it.
    The worst verdict wins; 'benign' only when someone said benign and nobody said worse."""
    found = sorted(((RANK[r["verdict"]], r["verdict"],
                     f"{r['provider']}: {r['indicator']} {r['verdict']}" + (f" (score {r['score']})" if r.get("score") is not None else ""))
                    for r in results if r.get("verdict") in ("malicious", "suspicious", "benign")), reverse=True)
    return {"verdict": found[0][1] if found else "unknown", "reasons": [x for _, _, x in found], "note": NOTE}

def alert_indicators(alert):
    inds = []
    ip = alert.get("entity", {}).get("source_ip")
    if ip:
        inds.append(ip)
    for i in alert.get("ioc", []) + alert.get("observables", []):     # observables: decoded C2 etc.
        if i not in inds:
            inds.append(i)
    return [i for i in inds if shareable(i)]

def enrich_alerts(alerts, looker):
    """alerts (list of _source dicts) -> {alert_id: intel block}. Each indicator is looked up once."""
    results, out = {}, {}
    for a in alerts:
        for ind in alert_indicators(a):
            if ind not in results:
                results[ind] = looker.lookup(ind)
    for a in alerts:
        # a list, not a dict keyed by IP: OpenSearch would read the dots of an IP as nested fields
        per = [{"indicator": i, "provider": prov, **res} for i in alert_indicators(a) for prov, res in results[i].items()]
        out[a["alert_id"]] = {"checked_at": iso(looker.clock()), "mode": looker.mode,
                              "indicators": per, "reputation": combine(per)}
    return out

# ---------------------------------------------------------------- connectivity test
TEST_INDICATORS = {"ip": "8.8.8.8", "domain": "google.com"}   # public, harmless, known to every provider

def test_providers(fetch=http_get, provs=None):
    """One request per provider (enabled or not) -> rows for a table. Uses no cache and writes no audit:
    it tests the key and the network path, nothing else. Costs one request of each quota."""
    rows = []
    for p in (provs if provs is not None else P.ALL):
        row = {"provider": p.name, "key": "set" if p.key else ("not needed" if not p.key_required else "MISSING")}
        if not p.enabled():
            rows.append({**row, "result": "skipped (no key)"}); continue
        kind = p.kinds[0]
        url, headers = p.request(TEST_INDICATORS[kind], kind)
        t0 = time.monotonic()
        try:
            status, body = fetch(url, headers, 20)
        except Exception as e:
            rows.append({**row, "http": "-", "ms": int((time.monotonic() - t0) * 1000),
                         "result": f"NO CONNECTION: {str(e)[:90]}"}); continue
        ms = int((time.monotonic() - t0) * 1000)
        hint = {401: "key rejected", 403: "forbidden (key or plan)", 429: "quota / rate limit reached"}.get(status)
        if hint:
            result = f"FAIL: {hint}"
        else:
            try:
                result = f"OK (verdict for {TEST_INDICATORS[kind]}: {p.parse(status, body, kind)['verdict']})"
            except Exception as e:
                result = f"FAIL: {str(e)[:90]}"
        rows.append({**row, "http": status, "ms": ms, "result": result})
    return rows

def print_table(rows):
    print(f"{'provider':19}{'key':12}{'http':>6}{'ms':>7}  result")
    for r in rows:
        print(f"{r['provider']:19}{r['key']:12}{str(r.get('http', '')):>6}{str(r.get('ms', '')):>7}  {r['result']}")

# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--check", metavar="INDICATOR", help="look up one public IP/domain and print the result")
    ap.add_argument("--test", action="store_true", help="connectivity test: one request per provider, shows why one fails")
    a = ap.parse_args()
    if a.test:                                   # works in every INTEL_MODE, needs no OpenSearch
        rows = test_providers(); print_table(rows)
        sys.exit(1 if any(r["result"].startswith(("FAIL", "NO CONNECTION")) for r in rows) else 0)
    enabled = [p.name for p in P.selected() if p.enabled()]
    print(f"mode: {MODE}   providers enabled: {', '.join(enabled) or 'none'}")
    if MODE == "off":
        print("INTEL_MODE=off: nothing to do"); return
    if a.check:
        if not shareable(a.check):
            sys.exit(f"{a.check} is private/internal and is never sent")
        import json
        print(json.dumps(Looker(MemoryStore(), mode="live").lookup(a.check), indent=2)); return

    from opensearchpy import OpenSearch
    from opensearchpy.helpers import scan, bulk
    es = OpenSearch(hosts=[OS_URL])
    alerts = [h["_source"] for h in scan(es, index=ALERTS, query={"query": {"match_all": {}}})]
    inds = sorted({i for al in alerts for i in alert_indicators(al)})
    print(f"{len(alerts)} alerts, {len(inds)} public indicator(s) to check")
    if a.dry_run:
        for i in inds: print("  ", i)
        print("dry run: nothing sent, nothing written"); return
    looker = Looker(OpenSearchStore(es))
    intel = enrich_alerts(alerts, looker)
    bulk(es, ({"_op_type": "update", "_index": ALERTS, "_id": aid, "doc": {"intel": block}} for aid, block in intel.items()))
    verdicts = collections.Counter(b["reputation"]["verdict"] for b in intel.values())
    print(f"requests sent this run: {dict(looker.sent) or 0}   alert verdicts: {dict(verdicts)}")
    print(f"written to '{ALERTS}' (field intel); cache '{CACHE}', audit '{AUDIT}'")

if __name__ == "__main__":
    main()
