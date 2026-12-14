"""Hybrid intel: Tier 1 feed parsers/build, enrichment with feeds, Tier 2 lookups (no network)."""
import contextlib, io, json, os, shutil, sys, tempfile, unittest

def quiet(fn, *a, **k):
    """Run fn without its console output (tables, progress): tests check return values, not prints."""
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return fn(*a, **k)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "intel"), os.path.join(ROOT, "enrichment"), os.path.join(ROOT, "detection")]
import common, providers, sync_feeds, lookup
from enrich import Context, enrich_record, Networks, merge_cve

j = lambda o: json.dumps(o).encode()

# ------------------------------------------------------------------ Tier 1 parsers
class FeedParsers(unittest.TestCase):
    def test_cve_record_cwe_and_cvss_from_cisa_adp(self):
        rec = {"containers": {"cna": {"descriptions": [{"lang": "en", "value": "Heartbleed"}],
                                      "problemTypes": [{"descriptions": [{"type": "text", "description": "n/a"}]}]},
                              "adp": [{"title": "CISA ADP Vulnrichment",
                                       "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "V"}}],
                                       "problemTypes": [{"descriptions": [{"type": "CWE", "cweId": "CWE-125"}]}]}]}}
        r = sync_feeds.parse_cve_record(j(rec))
        self.assertEqual(r["cwe"], ["CWE-125"]); self.assertEqual(r["cvss"]["score"], 7.5); self.assertEqual(r["description"], "Heartbleed")

    def test_ctid_kev_mapping(self):
        raw = j({"mapping_objects": [{"capability_id": "CVE-2017-5638", "attack_object_id": "T1190", "attack_object_name": "Exploit",
                                      "mapping_type": "exploitation_technique", "status": "complete"},
                                     {"capability_id": "CVE-X", "attack_object_id": None, "status": "complete"}]})
        self.assertEqual(sync_feeds.parse_ctid_kev(raw), {"CVE-2017-5638": [{"technique": "T1190", "name": "Exploit", "mapping_type": "exploitation_technique"}]})

    def test_attack_and_capec_drop_revoked_and_deprecated(self):
        att = j({"objects": [{"type": "attack-pattern", "name": "Unix Shell", "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.004"}],
                              "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
                             {"type": "attack-pattern", "name": "Old", "revoked": True, "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]}]})
        self.assertEqual(sync_feeds.parse_attack(att), {"T1059.004": {"name": "Unix Shell", "tactics": ["execution"]}})
        cap = j({"objects": [{"type": "attack-pattern", "name": "Command Delimiters", "x_capec_status": "Draft",
                              "external_references": [{"source_name": "capec", "external_id": "CAPEC-15"}, {"source_name": "cwe", "external_id": "CWE-78"}]},
                             {"type": "attack-pattern", "name": "Gone", "x_capec_status": "Deprecated",
                              "external_references": [{"source_name": "capec", "external_id": "CAPEC-1"}, {"source_name": "cwe", "external_id": "CWE-78"}]}]})
        self.assertEqual(sync_feeds.parse_capec(cap), {"CWE-78": [{"id": "CAPEC-15", "name": "Command Delimiters"}]})

    def test_blocklists(self):
        feodo = b'# comment\n"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\n"2026-01-01 00:00:00","45.77.53.176","443","online","2026-12-12","QakBot"\n'
        self.assertEqual(sync_feeds.parse_feodo(feodo)[0]["indicator"], "45.77.53.176")
        urlhaus = b"# URLhaus\nhttp://Evil.example.com/a.exe\nhttp://1.2.3.4/x\nhttps://evil.example.com:8080/b\n"
        self.assertEqual([r["indicator"] for r in sync_feeds.parse_urlhaus(urlhaus)], ["evil.example.com"])
        drop = b'{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n{"type":"metadata","timestamp":1}\n'
        self.assertEqual(sync_feeds.parse_drop(drop)[0]["cidr"], "1.10.16.0/20")
        epss = j({"data": [{"cve": "CVE-2014-0160", "epss": "0.94", "percentile": "0.99", "date": "2026-12-12"}]})
        self.assertAlmostEqual(sync_feeds.parse_epss(epss)["CVE-2014-0160"]["score"], 0.94)

class URLhausV2(unittest.TestCase):
    def test_csv_export_keeps_online_hosts_only(self):
        raw = (b'################\n# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n'
               b'"1","2026-12-12 10:00:00","http://bad.example.com/a.exe","online","2026-12-12","malware_download","exe","https://urlhaus.abuse.ch/url/1/","r"\n'
               b'"2","2026-12-12 10:01:00","http://gone.example.net/b","offline","","malware_download","","https://urlhaus.abuse.ch/url/2/","r"\n'
               b'"3","2026-12-12 10:02:00","http://5.6.7.8/c","online","","malware_download","","https://urlhaus.abuse.ch/url/3/","r"\n')
        self.assertEqual([r["indicator"] for r in sync_feeds.parse_urlhaus(raw)], ["bad.example.com"])

    def test_key_goes_in_url_and_is_masked_everywhere(self):
        old = sync_feeds.ABUSECH_KEY
        try:
            sync_feeds.ABUSECH_KEY = ""
            with self.assertRaises(RuntimeError):
                sync_feeds.feed_url("urlhaus")
            sync_feeds.ABUSECH_KEY = "s3cr3tKEY"
            url = sync_feeds.feed_url("urlhaus")
            self.assertIn("/v2/files/exports/s3cr3tKEY/", url)
            self.assertNotIn("s3cr3tKEY", sync_feeds.redact(f"{url}: HTTP 401"))
            rows = {r[0]: r for r in quiet(sync_feeds.check_sources, lambda u, h, t: (_ for _ in ()).throw(OSError(f"refused {u}")))}
            self.assertNotIn("s3cr3tKEY", rows["urlhaus"][3])
        finally:
            sync_feeds.ABUSECH_KEY = old

# ------------------------------------------------------------------ Tier 1 build + failure handling
class FeedBuild(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        with open(os.path.join(self.d, "assets.csv"), "w") as f:
            f.write("hostname,ip,role,criticality,owner,cves\nweb,,web,4,x,CVE-2017-5638;CVE-2017-0144\n")
        os.makedirs(os.path.join(self.d, "feeds", "src"))
        snap = lambda n, data: sync_feeds.write_json(os.path.join(self.d, "feeds", "src", f"{n}.json"),
                                                     {"url": f"u/{n}", "fetched_at": "2026-12-13T00:00:00Z", "data": data})
        snap("cve", {"CVE-2017-5638": {"description": "Struts", "cwe": ["CWE-755"], "cvss": {"score": 9.8}},
                     "CVE-2017-0144": {"description": "EternalBlue", "cwe": ["CWE-noinfo"], "cvss": None}})
        snap("kev", {"CVE-2017-0144": {"date_added": "2022-02-10", "ransomware": "Known", "cwes": ["CWE-20"]}})
        snap("ctid_kev", {"CVE-2017-5638": [{"technique": "T1190", "name": "x", "mapping_type": "exploitation_technique"}]})
        snap("attack", {"T1190": {"name": "Exploit Public-Facing Application", "tactics": ["initial-access"]}})
        snap("capec", {"CWE-20": [{"id": f"CAPEC-{i}", "name": "n"} for i in range(51)], "CWE-755": [{"id": "CAPEC-1", "name": "n"}]})
        snap("feodo", [{"indicator": "45.77.53.176", "type": "ip", "severity": "high", "description": "C2"}])
        snap("drop", [{"cidr": "1.10.16.0/20", "severity": "high", "description": "DROP"}])
    def tearDown(self):
        shutil.rmtree(self.d)

    def test_catalog(self):
        cat = quiet(sync_feeds.build, self.d)
        s = cat["CVE-2017-5638"]
        self.assertEqual(s["attack_basis"], "ctid-kev-mapping"); self.assertEqual(s["attack"][0]["tactics"], ["initial-access"])
        e = cat["CVE-2017-0144"]
        self.assertEqual(e["cwe"], ["CWE-20"])                     # CVE record says noinfo -> KEV's CWE
        self.assertTrue(e["kev"]["listed"]); self.assertNotIn("capec", e)   # CWE-20 too broad: no CAPEC list
        self.assertIn("too broad", e["capec_note"])

    def test_failed_source_keeps_previous_snapshot(self):
        orig = sync_feeds.run_source
        sync_feeds.run_source = lambda name, d: (_ for _ in ()).throw(RuntimeError("network down"))
        argv = sys.argv
        try:
            sys.argv = ["sync_feeds.py", "--only", "feodo", "--data-dir", self.d]
            quiet(sync_feeds.main)
        finally:
            sync_feeds.run_source, sys.argv = orig, argv
        with open(os.path.join(self.d, "feeds", "manifest.json")) as fh:
            m = json.load(fh)
        self.assertEqual(m["feodo"]["status"], "failed")
        with open(os.path.join(self.d, "feeds", "ioc_feeds.csv")) as fh:
            self.assertIn("45.77.53.176", fh.read())

    def test_enrichment_reads_feeds(self):
        quiet(sync_feeds.build, self.d)
        for f in ("ioc.csv",):
            with open(os.path.join(self.d, f), "w") as fh:
                fh.write("indicator,type,source,severity,description\n")
        for f in ("cve_context.json", "technique_hints.json"):
            shutil.copy(os.path.join(ROOT, "enrichment", "data", f), self.d)
        ctx = Context(self.d)
        msg = 'Deny tcp src outside:45.77.53.176/443 dst outside:1.10.20.5/80 by access-group "x"'
        doc = enrich_record({"sourcetype": "cisco_asa", "host": "fw", "msg_id": "106023", "event_time": "t",
                             "raw": "x", "message": msg}, ctx)
        kinds = {m["field"]: m["type"] for m in doc["threat"]["matches"]}
        self.assertEqual(kinds, {"source.ip": "ip", "destination.ip": "network"})
        self.assertEqual(ctx.cve["CVE-2017-5638"]["cwe"], ["CWE-755"])           # synced fact replaces hand-written

# ------------------------------------------------------------------ enrichment helpers
class EnrichHelpers(unittest.TestCase):
    def test_networks(self):
        n = Networks([{"cidr": "10.0.0.0/8"}, {"cidr": "1.10.16.0/20"}, {"cidr": "2001:db8::/32"}, {"cidr": "bad"}])
        self.assertIsNotNone(n.match("1.10.31.255")); self.assertIsNone(n.match("1.10.32.0"))
        self.assertIsNotNone(n.match("2001:db8::1")); self.assertIsNone(n.match("not-an-ip")); self.assertEqual(len(n), 3)

    def test_merge_cve_keeps_analyst_attack_when_no_expert_mapping(self):
        m = merge_cve({"CVE-A": {"cwe": ["CWE-119"], "attack": ["T1210"], "attack_basis": "analyst-assigned"}},
                      {"CVE-A": {"cwe": ["CWE-125"]}}, {"T1210": {"name": "Exploitation of Remote Services", "tactics": ["lateral-movement"]}})
        self.assertEqual(m["CVE-A"]["cwe"], ["CWE-125"]); self.assertEqual(m["CVE-A"]["attack_basis"], "analyst-assigned")
        self.assertEqual(m["CVE-A"]["attack_detail"][0]["name"], "Exploitation of Remote Services")

    def test_domain_ioc_matches_parent_domain(self):
        ctx = Context(); ctx.ioc["evil.example.com"] = {"type": "domain", "source": "t", "severity": "high"}
        doc = enrich_record({"sourcetype": "apache_access", "host": "WEB", "src_ip": "1.2.3.4", "method": "GET",
                             "url": "http://cdn.evil.example.com/x", "status": "200", "bytes": "1", "event_time": "t", "raw": "x"}, ctx)
        self.assertEqual(doc["threat"]["matches"][0]["indicator"], "evil.example.com")

# ------------------------------------------------------------------ privacy guard
class Privacy(unittest.TestCase):
    def test_only_public_indicators_are_shareable(self):
        for ok in ("8.8.8.8", "167.114.13.150", "evil.example.com"):
            self.assertTrue(common.shareable(ok), ok)
        for no in ("10.0.0.12", "192.168.9.50", "172.31.12.76", "127.0.0.1", "FYODOR-L", "fyodor-l.froth.ly",
                   "svcvnc", "printer.local", "", None, "100.64.0.1"):
            self.assertFalse(common.shareable(no), no)

# ------------------------------------------------------------------ Tier 2 providers
class ProviderParsing(unittest.TestCase):
    def test_abuseipdb(self):
        r = providers.AbuseIPDB().parse(200, j({"data": {"abuseConfidenceScore": 100, "totalReports": 812}}), "ip")
        self.assertEqual((r["verdict"], r["score"]), ("malicious", 100))
        self.assertEqual(providers.AbuseIPDB().parse(200, j({"data": {"abuseConfidenceScore": 0}}), "ip")["verdict"], "unknown")
    def test_greynoise(self):
        g = providers.GreyNoise()
        self.assertEqual(g.parse(404, b"{}", "ip")["verdict"], "unknown")
        self.assertEqual(g.parse(200, j({"classification": "benign", "riot": True, "name": "Google"}), "ip")["verdict"], "benign")
        self.assertEqual(g.parse(200, j({"classification": "malicious", "noise": True}), "ip")["verdict"], "malicious")
    def test_virustotal(self):
        v = providers.VirusTotal()
        body = j({"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "harmless": 60}, "reputation": -20}}})
        self.assertEqual(v.parse(200, body, "ip")["verdict"], "malicious")
        self.assertEqual(v.request("evil.example.com", "domain")[0], "https://www.virustotal.com/api/v3/domains/evil.example.com")
    def test_shodan(self):
        s = providers.ShodanInternetDB()
        self.assertEqual(s.parse(404, b'{"detail":"No information available"}', "ip")["verdict"], "unknown")
        self.assertEqual(s.parse(200, j({"ports": [22], "tags": ["compromised"]}), "ip")["verdict"], "suspicious")
    def test_crowdsec(self):
        c = providers.CrowdSec()
        body = j({"reputation": "malicious", "behaviors": [{"name": "ssh:bruteforce"}],
                  "mitre_techniques": [{"name": "T1110"}], "scores": {"overall": {"total": 4}},
                  "classifications": {"false_positives": []}, "history": {"first_seen": "2025-01-01"}})
        r = c.parse(200, body, "ip")
        self.assertEqual((r["verdict"], r["score"]), ("malicious", 4)); self.assertEqual(r["details"]["behaviors"], ["ssh:bruteforce"])
        self.assertEqual(c.parse(200, j({"classifications": {"false_positives": [{"name": "seo:crawler"}]}}), "ip")["verdict"], "benign")
        self.assertEqual(c.parse(404, b"{}", "ip")["verdict"], "unknown")
        self.assertEqual(c.request("1.2.3.4", "ip")[0], "https://cti.api.crowdsec.net/v2/smoke/1.2.3.4")
    def test_otx_pulses_never_say_malicious(self):
        o = providers.OTX()
        self.assertEqual(o.parse(200, j({"pulse_info": {"count": 40, "pulses": [{"name": "SSH scanners"}]}}), "ip")["verdict"], "suspicious")
        self.assertEqual(o.parse(200, j({"pulse_info": {"count": 1}}), "ip")["verdict"], "unknown")
        self.assertEqual(o.parse(200, j({"pulse_info": {"count": 9}, "validation": [{"source": "alexa", "name": "Top domain"}]}), "domain")["verdict"], "benign")
        self.assertTrue(o.request("evil.example.com", "domain")[0].endswith("/indicators/domain/evil.example.com/general"))
    def test_provider_selection_and_keys(self):
        old = {k: os.environ.get(k) for k in ("INTEL_PROVIDERS", "CROWDSEC_API_KEY", "GREYNOISE_API_KEY")}
        try:
            os.environ["INTEL_PROVIDERS"] = "crowdsec,greynoise"; os.environ.pop("CROWDSEC_API_KEY", None)
            os.environ.pop("GREYNOISE_API_KEY", None)
            names = [p.name for p in providers.selected() if p.enabled()]
            self.assertEqual(names, ["greynoise"])               # crowdsec has no key; greynoise works keyless
            self.assertEqual(providers.GreyNoise().request("1.2.3.4", "ip")[1], {})   # no key header sent
        finally:
            for k, v in old.items():
                os.environ.pop(k, None)
                if v is not None: os.environ[k] = v
    def test_errors_raise_so_they_are_not_cached(self):
        with self.assertRaises(RuntimeError):
            providers.AbuseIPDB().parse(429, b'{"errors":[{"status":429}]}', "ip")

# ------------------------------------------------------------------ Tier 2 lookup flow
class FakeHTTP:
    def __init__(self, status=200, body=None, fail=False):
        self.calls, self.status, self.body, self.fail = [], status, body or j({"data": {"abuseConfidenceScore": 90}}), fail
    def __call__(self, url, headers, timeout):
        self.calls.append(url)
        if self.fail: raise OSError("network unreachable")
        return self.status, self.body

class Abuse(providers.AbuseIPDB):
    key_env = None; key_required = False; limit = 2; min_interval = 0

class Lookups(unittest.TestCase):
    def mk(self, mode="live", http=None, store=None):
        self.http = http or FakeHTTP(); self.store = store or lookup.MemoryStore()
        return lookup.Looker(self.store, mode=mode, provs=[Abuse()], fetch=self.http, sleep=lambda s: None)

    def test_live_then_cache(self):
        lk = self.mk()
        r1 = lk.lookup("167.114.13.150"); r2 = lk.lookup("167.114.13.150")
        self.assertEqual(r1["abuseipdb"]["source"], "live"); self.assertEqual(r2["abuseipdb"]["source"], "cache")
        self.assertEqual(len(self.http.calls), 1); self.assertEqual(len(self.store.log), 1)   # one request, one audit line

    def test_cache_mode_sends_nothing(self):
        lk = self.mk(mode="cache")
        self.assertEqual(lk.lookup("167.114.13.150"), {}); self.assertEqual(self.http.calls, [])

    def test_private_never_sent(self):
        lk = self.mk()
        for ind in ("10.0.0.12", "192.168.9.50", "fyodor-l.froth.ly"):
            self.assertEqual(lk.lookup(ind), {})
        self.assertEqual(self.http.calls, []); self.assertEqual(self.store.log, [])

    def test_quota_counted_from_audit_log(self):
        lk = self.mk()
        for ip in ("1.1.1.1", "8.8.8.8"): lk.lookup(ip)
        self.assertEqual(lk.lookup("9.9.9.9")["abuseipdb"]["status"], "quota_exhausted")
        self.assertEqual(len(self.http.calls), 2)
        # a new run with the same store still sees the quota as used
        self.assertEqual(self.mk(store=self.store).lookup("4.4.4.4")["abuseipdb"]["status"], "quota_exhausted")

    def test_network_failure_fails_open_and_is_audited(self):
        lk = self.mk(http=FakeHTTP(fail=True))
        self.assertEqual(lk.lookup("8.8.8.8")["abuseipdb"]["status"], "unavailable")
        self.assertEqual(self.store.log[0]["status"], "error"); self.assertEqual(self.store.cache, {})

    def test_enrich_alerts_and_verdict(self):
        lk = self.mk()
        alerts = [{"alert_id": "A1", "entity": {"source_ip": "167.114.13.150"}, "ioc": []},
                  {"alert_id": "A2", "entity": {"host": "FYODOR-L"}, "ioc": []}]
        out = lookup.enrich_alerts(alerts, lk)
        self.assertEqual(out["A1"]["reputation"]["verdict"], "malicious")
        self.assertEqual(out["A1"]["indicators"][0]["indicator"], "167.114.13.150")   # list, not a dict keyed by IP
        self.assertEqual(out["A2"]["reputation"]["verdict"], "unknown"); self.assertEqual(len(self.http.calls), 1)

    def test_combine_worst_wins(self):
        r = lookup.combine([{"indicator": "x", "provider": "greynoise", "verdict": "benign"},
                            {"indicator": "x", "provider": "virustotal", "verdict": "suspicious", "score": 1}])
        self.assertEqual(r["verdict"], "suspicious"); self.assertIn("current reputation", r["note"])

# ------------------------------------------------------------------ connectivity tests
class Connectivity(unittest.TestCase):
    def test_provider_test_explains_failures(self):
        class K(providers.AbuseIPDB): key_env = None; key_required = False
        class V(providers.VirusTotal): key_env = None; key_required = False
        def fetch(url, headers, timeout):
            if "abuseipdb" in url: return 401, b'{"errors":[{"detail":"Authentication failed"}]}'
            raise OSError("Tunnel connection failed: 403")
        rows = {r["provider"]: r for r in lookup.test_providers(fetch, [K(), V()])}
        self.assertEqual(rows["abuseipdb"]["result"], "FAIL: key rejected")
        self.assertTrue(rows["virustotal"]["result"].startswith("NO CONNECTION"))

    def test_provider_without_key_is_skipped(self):
        class NoKey(providers.VirusTotal): key_env = "NO_SUCH_KEY_ENV"
        skip = lookup.test_providers(lambda *a: (200, b"{}"), [NoKey()])[0]
        self.assertEqual((skip["key"], skip["result"]), ("MISSING", "skipped (no key)"))

    def test_provider_test_ok(self):
        class S(providers.ShodanInternetDB): pass
        r = lookup.test_providers(lambda u, h, t: (200, j({"ports": [53], "tags": []})), [S()])[0]
        self.assertTrue(r["result"].startswith("OK")); self.assertIn("8.8.8.8", r["result"])

    def test_feed_check_uses_range_and_reports(self):
        seen = []
        def fetch(url, headers, timeout):
            seen.append(headers.get("Range"))
            if "abuse.ch" in url: return 401, b""
            if "spamhaus" in url: raise OSError("unreachable")
            return 206, b"{"
        rows = {r[0]: r[3] for r in quiet(sync_feeds.check_sources, fetch)}
        self.assertEqual(set(seen) - {None}, {"bytes=0-0"})
        self.assertEqual(rows["kev"], "OK"); self.assertIn("ABUSECH_AUTH_KEY", rows["feodo"])
        self.assertTrue(rows["drop"].startswith("NO CONNECTION"))

# ------------------------------------------------------------------ incidents
class IncidentReputation(unittest.TestCase):
    def alert(self, i, level, verdict=None):
        a = {"alert_id": f"A{i}", "rule": {"name": f"r{i}", "title": f"t{i}", "level": level, "technique": [], "tactic": []},
             "window": {"start": "2018-08-20T10:00:00Z", "end": "2018-08-20T10:05:00Z"},
             "entity": {"source_ip": "167.114.13.150"}, "max_criticality": 3, "event_count": 5,
             "evidence": {"event_ids": [f"e{i}"], "sample": ["s"]}}
        if verdict:
            a["intel"] = {"reputation": {"verdict": verdict, "reasons": ["abuseipdb: x malicious"], "note": "n"}}
        return a
    def test_malicious_adds_one(self):
        import incidents
        base = incidents.build_all([self.alert(1, "high")])[0]["priority"]["score"]
        rep = incidents.build_all([self.alert(1, "high", "malicious")])[0]
        self.assertEqual(rep["priority"]["score"], base + 1); self.assertEqual(rep["reputation"]["verdict"], "malicious")
    def test_reputation_alone_never_escalates(self):
        import incidents
        self.assertEqual(incidents.build_all([self.alert(1, "medium", "malicious")]), [])

if __name__ == "__main__":
    unittest.main()
