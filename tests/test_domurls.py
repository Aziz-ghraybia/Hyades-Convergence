"""DomURLs: DNS source (extractor reduction, enrichment) and the domain detector (detection/domurls_job.py)."""
import gzip, csv, json, os, sys, tempfile, unittest, zlib
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "detection"), os.path.join(ROOT, "enrichment"), os.path.join(ROOT, "tools", "bots")]
import enrich as E
from enrich import Context, enrich_record
import extract_bots
try:
    import numpy as np, sklearn  # noqa: F401
    import domurls_job as J
    from alert_schema import validate
except ImportError:
    J = None

def stream(src, q, ts, qtype="A", answers=("1.2.3.4",), stats=False):
    d = {"timestamp": ts, "endtime": ts, "count": 5} if stats else {
        "timestamp": ts, "endtime": ts, "src_ip": src, "src_port": 51000, "dest_ip": "172.16.0.2", "dest_port": 53,
        "query": [q], "query_type": [qtype], "reply_code": "NoError", "host_addr": list(answers), "transport": "udp",
        "message_type": ["QUERY", "RESPONSE"]}
    return json.dumps(d)

def env(raw, t, n):
    return {"t": t, "role": "dns", "sourcetype": "dns", "host": "BSTOLL-L", "event_time": json.loads(raw)["timestamp"], "raw": raw, "_n": n}

class Extractor(unittest.TestCase):
    def test_reduce_dns(self):
        ev = [env(stream("10.1.1.1", "ws014.coinhive.com", "2018-08-20T13:38:01Z"), 1, 0),
              env(stream("10.1.1.1", "WS014.coinhive.com.", "2018-08-20T13:38:40Z"), 2, 1),   # same minute, same name
              env(stream("10.1.1.1", "ws014.coinhive.com", "2018-08-20T13:39:02Z"), 3, 2),    # next minute: kept
              env(stream("10.1.1.2", "ws014.coinhive.com", "2018-08-20T13:38:05Z"), 4, 3),    # other client: kept
              env(stream(None, None, "2018-08-20T13:38:00Z", stats=True), 5, 4)]               # statistics row: dropped
        kept = extract_bots.reduce_all(ev + [{"t": 0, "sourcetype": "sysmon", "raw": "x", "_n": 9}])
        self.assertEqual(sorted(e["_n"] for e in kept), [0, 2, 3, 9])
        self.assertEqual(extract_bots.SOURCES["dns"], ("stream:dns", "dns"))

class Enrichment(unittest.TestCase):
    ctx = Context()
    def enrich(self, raw, ctx=None):
        return enrich_record({"event_id": "d" * 24, "sourcetype": "dns", "host": "BSTOLL-L", "source_ip": "10.0.0.16",
                              "event_time": "2018-08-20T13:38:01.000Z", "raw": raw}, ctx or self.ctx)
    def test_lookup(self):
        d = self.enrich(stream("192.168.247.131", "ws014.coinhive.com.", "2018-08-20T13:38:01Z", answers=("94.130.164.163", "x")))
        self.assertEqual(d["event"]["action"], "dns-query")
        self.assertEqual(d["dns"]["question"]["name"], "ws014.coinhive.com")
        self.assertEqual(d["dns"]["question"]["registered_domain"], "coinhive.com")
        self.assertEqual((d["dns"]["question"]["type"], d["dns"]["response_code"]), ("A", "NoError"))
        self.assertEqual(d["dns"]["resolved_ip"], ["94.130.164.163"])          # non-IP answers dropped (ip mapping)
        self.assertEqual((d["source"]["ip"], d["destination"]["port"]), ("192.168.247.131", 53))
        self.assertEqual(d["observer"]["hostname"], "BSTOLL-L")
    def test_internal_and_string_query(self):
        raw = json.loads(stream("10.1.1.1", "x", "2018-08-20T13:38:01Z")); raw["query"] = "sepmserver.localdomain"
        d = self.enrich(json.dumps(raw))
        self.assertEqual(d["dns"]["question"]["name"], "sepmserver.localdomain")   # a bare string, not a list
        self.assertNotIn("registered_domain", d["dns"]["question"])
    def test_ioc_on_query(self):
        ctx = Context()
        ctx.ioc["coinhive.com"] = {"indicator": "coinhive.com", "type": "domain", "source": "test", "severity": "high"}
        d = self.enrich(stream("10.1.1.1", "ws001.coinhive.com", "2018-08-20T13:38:01Z"), ctx)
        self.assertTrue(d["threat"]["ioc_match"])
        self.assertEqual((d["threat"]["matches"][0]["field"], d["threat"]["matches"][0]["indicator"]), ("dns.question.name", "coinhive.com"))
    @unittest.skipUnless(E.tldextract, "tldextract not installed")
    def test_registered_domain(self):
        rd = E.registered_domain
        self.assertEqual([rd(x) for x in ("a.b.co.uk", "kw34h-lithi-owo.tk", "1.2.3.4", "f.4.ip6.arpa", "mars.i-08e52f8b5a034012d", "")],
                         ["b.co.uk", "kw34h-lithi-owo.tk", "", "", "", ""])

class FakeEncoder:
    """Character trigram counts hashed into 64 buckets: deterministic, enough to separate the toy classes."""
    name = "fake-encoder"
    def __init__(self): self.calls = []
    def __call__(self, texts):
        self.calls.append(list(texts))
        X = np.zeros((len(texts), 64))
        for i, t in enumerate(texts):
            s = f"^{t}$"
            for j in range(len(s) - 2):
                X[i, zlib.crc32(s[j:j + 3].encode()) % 64] += 1
        return X

def dns_doc(i, ip, name, ts, reg=None):
    return (f"e{i}", {"@timestamp": ts, "event": {"dataset": "dns", "original": "{}"}, "source": {"ip": ip},
                      "dns": {"question": {"name": name, "type": "A", "registered_domain": reg if reg is not None else name},
                              "response_code": "NoError", "resolved_ip": ["1.2.3.4"]},
                      "threat": {"ioc_match": False, "matches": []}})

@unittest.skipIf(J is None, "numpy / scikit-learn not installed")
class Detector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        bad = [f"secure-{w}-verify{n}.top" for w in ("login", "account", "paypal", "bank", "update") for n in range(40)]
        good = [f"{w}{n}.com" for w in ("news", "shop", "cloud", "media", "photo") for n in range(40)]
        cls.domains, cls.y = bad + good, np.array([1] * len(bad) + [0] * len(good))
        cls.head = J.train(FakeEncoder(), cls.domains, cls.y, log=lambda s: None)
    def test_train(self):
        h = self.head
        self.assertGreater(h["metrics"]["auc"], 0.9)
        self.assertLessEqual(h["metrics"]["chosen"]["fpr"], J.MAX_FPR)
        self.assertEqual((h["dim"], h["train_size"], h["model"]), (64, 400, "fake-encoder"))
        json.dumps(h)                                            # saved as JSON, no pickle
    def test_pick_threshold(self):
        benign = np.linspace(0.0, 0.99, 200)                        # 200 benign scores: 1% = 2 may pass
        p, y = np.concatenate([benign, [0.995, 1.0]]), np.array([0] * 200 + [1, 1])
        t = J.pick_threshold(p, y)
        self.assertEqual(int((benign >= t).sum()), 2)
        self.assertGreater(t, benign[-3]); self.assertLessEqual(t, benign[-2])
        sat = np.array([1.0] * 10 + [0.2] * 90 + [1.0] * 5); ys = np.array([0] * 100 + [1] * 5)
        self.assertGreater(J.pick_threshold(sat, ys), 1.0)          # saturated benign scores: nothing passes, no silent fallback
    def test_run(self):
        docs = [dns_doc(1, "10.1.1.1", "secure-login-verify7.top", "2018-08-20T15:13:00.000Z"),
                dns_doc(2, "10.1.1.1", "secure-login-verify7.top", "2018-08-20T15:17:00.000Z"),
                dns_doc(3, "10.1.1.2", "secure-login-verify7.top", "2018-08-20T15:20:00.000Z"),
                dns_doc(4, "10.1.1.1", "news3.com", "2018-08-20T15:13:00.000Z"),
                dns_doc(5, "10.1.1.1", "google.com", "2018-08-20T15:13:00.000Z"),              # known
                dns_doc(6, "10.1.1.1", "splunk.froth.ly", "2018-08-20T15:13:00.000Z", "froth.ly"),  # organisation
                dns_doc(7, "10.1.1.1", "sepmserver.localdomain", "2018-08-20T15:13:00.000Z", "")]   # internal
        enc, cache = FakeEncoder(), {}
        alerts, rep = J.run(docs, enc, self.head, known={"google.com"}, cache=cache)
        self.assertEqual(rep["domains"], {"scored": 2, "known": 1, "internal": 2})
        self.assertEqual(sorted(enc.calls[0]), ["news3.com", "secure-login-verify7.top"])   # each domain scored once
        self.assertEqual([(a["entity"]["source_ip"], a["domain"], a["lookups"]) for a in alerts],
                         [("10.1.1.1", "secure-login-verify7.top", 2), ("10.1.1.2", "secure-login-verify7.top", 1)])
        a = alerts[0]
        validate(a)
        self.assertEqual((a["detector"], a["rule"]["name"], a["rule"]["technique"]), ("model:domurls", "domurls", ["T1071.004"]))
        self.assertEqual(a["window"], {"start": "2018-08-20T15:13:00.000Z", "end": "2018-08-20T15:17:00.000Z"})
        self.assertGreaterEqual(a["scores"]["domurls"], self.head["threshold"])
        self.assertIn("10.1.1.1 asked A secure-login-verify7.top -> NoError 1.2.3.4", a["evidence"]["sample"][0])
        self.assertIn("secure-login-verify7.top", a["observables"])
        J.run(docs, enc, self.head, known={"google.com"}, cache=cache)
        self.assertEqual(len(enc.calls), 1)                          # second run: all scores from the cache
        none, _ = J.run(docs, FakeEncoder(), self.head, known={"google.com"}, threshold=1.01)
        self.assertEqual(none, [])
    def test_baseline_encoder(self):
        enc = J.NgramEncoder(self.domains)
        h = J.train(enc, self.domains, self.y, log=lambda s: None)
        self.assertEqual((h["model"], J.make_encoder(h["model"]).name), ("char-ngram-baseline", "char-ngram-baseline"))
        self.assertGreater(h["metrics"]["auc"], 0.9)
    def test_ioc_makes_high(self):
        i, d = dns_doc(1, "10.1.1.1", "secure-bank-verify3.top", "2018-08-20T15:13:00.000Z")
        d["threat"] = {"ioc_match": True, "matches": [{"indicator": "secure-bank-verify3.top"}]}
        a = J.alert_for("10.1.1.1", "secure-bank-verify3.top", [(i, d)], 0.6, {**self.head, "threshold": 0.5})
        self.assertEqual((a["rule"]["level"], a["ioc"]), ("high", ["secure-bank-verify3.top"]))

@unittest.skipIf(J is None, "numpy / scikit-learn not installed")
class Downstream(unittest.TestCase):
    """Incident title, the analyst's 'why' and the response playbook for DomURLs alerts."""
    def alerts(self):
        head = {"threshold": 0.8, "model": "m"}
        return [J.alert_for("10.1.1.1", dom, [dns_doc(i, "10.1.1.1", "ws." + dom, f"2018-08-20T15:1{i}:00.000Z")], p, head)
                for i, (dom, p) in enumerate([("a-bad.top", 0.85), ("b-bad.tk", 0.97), ("c-bad.ru", 0.9), ("d-bad.xyz", 0.81)])]
    def test_incident_title(self):
        import incidents
        self.assertEqual(incidents.incident_titles(self.alerts()),
                         ["Suspicious domains looked up: b-bad.tk, c-bad.ru, a-bad.top (+1)"])
    def test_analyst(self):
        sys.path.insert(0, os.path.join(ROOT, "analyst"))
        import core
        r = core.alert_reasons(self.alerts()[1])
        self.assertEqual(r[0], "DomURLs score 0.97 (alert threshold 0.8) for b-bad.tk: 1 lookup(s) of ws.b-bad.tk")
        self.assertEqual(r[1], "resolved to 1.2.3.4")
        self.assertIn("model:domurls", core.DETECTORS)
        pb = json.load(open(os.path.join(ROOT, "analyst", "playbooks.json")))["T1071"]
        ids = {x for st in pb["steps"] for x in st["d3fend"]}
        self.assertIn("D3-DNSDL", ids); self.assertTrue(ids <= set(core.D3FEND))

class Lists(unittest.TestCase):
    """The shipped lists: well formed, balanced, and none of the BOTS v3 domains we evaluate on is in them."""
    def test_lists(self):
        with open(os.path.join(ROOT, "detection", "domurls", "train_domains.csv")) as f:
            rows = list(csv.DictReader(f))
        labels = [r["label"] for r in rows]
        self.assertEqual((labels.count("0") > 4000, labels.count("1") > 4000), (True, True))
        with gzip.open(os.path.join(ROOT, "detection", "domurls", "known_domains.txt.gz"), "rt") as f:
            known = set(f.read().split())
        self.assertGreater(len(known), 50000)
        names = {r["domain"] for r in rows}
        for d in ("coinhive.com", "platinum-casino.ru", "dereksing.top", "kw34h-lithi-owo.tk", "acrobatverify.com"):
            self.assertNotIn(d, names); self.assertNotIn(d, known)
        self.assertIn("doubleclick.net", known)

if __name__ == "__main__":
    unittest.main()
