"""Run from repo root:  python3 -m unittest tests.test_enrichment -v"""
import json, os, re, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "enrichment"))
from enrich import Context, enrich_record
from tests.test_parsers import load_parsers, LABEL

def _lines(path):
    with open(path) as f:
        return f.readlines()

def parse(row):
    label = LABEL[row["sourcetype"]]
    m = load_parsers()[label].match(row["_raw"])
    rec = {"sourcetype": label, "host": row["host"], "source_ip": "10.0.0.1",
           "event_time": "2018-08-20T15:18:00.000Z", "raw": row["_raw"]}
    rec.update({k: v for k, v in m.groupdict().items() if v is not None})
    return rec

class T(unittest.TestCase):
    ctx = Context()
    def rows(self):
        for l in _lines(os.path.join(ROOT, "tests/fixtures/bots_samples.ndjson")):
            r = json.loads(l)
            if r["sourcetype"] in LABEL: yield r
    def test_all_samples_enrich(self):
        n = 0
        for r in self.rows():
            d = enrich_record(parse(r), self.ctx); n += 1
            self.assertTrue(d["enrichment"]["parsed_ok"])
            self.assertIn("host", d)
        self.assertGreater(n, 0)
    def test_firewall_deny(self):
        rec = {"sourcetype": "cisco_asa", "host": "FROTHLY-FW1", "event_time": "2018-08-20T15:18:00.000Z", "raw": "x",
               "msg_id": "106023", "severity": "4",
               "message": 'Deny tcp src inside:192.168.9.50/63348 dst outside:204.107.141.25/4282 by access-group "inside_access_in" [0x0, 0x0]'}
        d = enrich_record(rec, self.ctx)
        self.assertEqual(d["source"]["ip"], "192.168.9.50"); self.assertEqual(d["destination"]["port"], 4282)
        self.assertEqual(d["event"]["action"], "deny"); self.assertFalse(d["destination"]["is_private"])
        # the firewall is the observer, not a party: it must not set max_criticality
        self.assertEqual(d["asset"]["observer"]["criticality"], 3)
        self.assertNotIn("host", d["asset"]); self.assertNotIn("max_criticality", d["asset"])
    def test_ssh_ioc(self):
        rec = {"sourcetype": "linux_auth", "host": "ip-172-31-12-76", "log_host": "ip-172-31-12-76", "process": "sshd", "event_time": "t",
               "raw": "x", "message": "Failed password for invalid user admin from 121.18.238.115 port 58191 ssh2"}
        ctx = Context()   # ioc.csv ships empty on purpose; inject a test indicator
        ctx.ioc["121.18.238.115"] = {"indicator": "121.18.238.115", "type": "ip", "source": "test", "severity": "medium"}
        d = enrich_record(rec, ctx)
        self.assertEqual(d["user"]["name"], "admin"); self.assertTrue(d["threat"]["ioc_match"])
        self.assertEqual(d["threat"]["technique_hint"]["technique"], "T1110")
        self.assertEqual(d["asset"]["max_criticality"], 4)
    def test_failed_logon(self):
        msg = ("An account failed to log on.\n\nSubject:\n\tAccount Name:\t\tBGIST-L$\n\nLogon Type:\t\t3\n\n"
               "Account For Which Logon Failed:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\tadministrator\n\n"
               "Network Information:\n\tWorkstation Name:\tX\n\tSource Network Address:\t10.0.0.99\n\tSource Port:\t\t1")
        rec = {"sourcetype": "windows_security", "host": "BGIST-L", "computer": "BGIST-L.froth.ly", "event_code": "4625",
               "keywords": "Audit Failure", "task_category": "Logon", "event_time": "t", "raw": "x", "message": msg}
        d = enrich_record(rec, self.ctx)
        self.assertEqual(d["user"]["name"], "administrator"); self.assertEqual(d["source"]["ip"], "10.0.0.99")
        self.assertEqual(d["event"]["outcome"], "failure"); self.assertEqual(d["threat"]["technique_hint"]["technique"], "T1110")
    def test_group_member_added_user_normalised(self):
        # real BOTS v3 4732 shape: the member has only a Security ID 'DOMAIN\\name'
        msg = ("A member was added to a security-enabled local group.\n\nSubject:\n\tSecurity ID:\t\tAzureAD\\FyodorMalteskesko\n"
               "\tAccount Name:\t\tFyodorMalteskesko\n\nMember:\n\tSecurity ID:\t\tFYODOR-L\\svcvnc\n\tAccount Name:\t\t-\n\n"
               "Group:\n\tSecurity ID:\t\tBUILTIN\\Administrators\n\tGroup Name:\t\tAdministrators\n")
        rec = {"sourcetype": "windows_security", "host": "FYODOR-L", "computer": "FYODOR-L.froth.ly", "event_code": "4732",
               "keywords": "Audit Success", "task_category": "Security Group Management", "event_time": "t", "raw": "x", "message": msg}
        d = enrich_record(rec, self.ctx)
        self.assertEqual(d["user"]["name"], "svcvnc"); self.assertEqual(d["user"]["domain"], "FYODOR-L")
        self.assertEqual(d["group"]["name"], "Administrators"); self.assertEqual(d["winlog"]["actor"]["user"], "FyodorMalteskesko")
    def test_apache(self):
        rec = {"sourcetype": "apache_access", "host": "WEB", "src_ip": "172.16.0.149", "user": "-", "method": "GET", "url": "/", "status": "200",
               "bytes": "19591", "user_agent": "ELB-HealthChecker/2.0", "event_time": "t", "raw": "x"}
        d = enrich_record(rec, self.ctx)
        self.assertEqual(d["http"]["response"]["status_code"], 200); self.assertNotIn("name", d.get("user", {}))
    def test_event_id_carried_not_duplicated(self):
        rec = {"event_id": "abc123", "sourcetype": "apache_access", "host": "WEB", "src_ip": "1.2.3.4", "method": "GET",
               "url": "/", "status": "200", "bytes": "1", "event_time": "t", "raw": "x"}
        d = enrich_record(rec, self.ctx)
        self.assertEqual(d["event"]["id"], "abc123"); self.assertNotIn("event_id", d["parsed"])
        from enrich import doc_id
        self.assertEqual(doc_id(rec, "0-1"), "abc123"); self.assertEqual(doc_id({}, "0-1"), "0-1")
    def test_shipped_ioc_list_has_no_self_observed_rows(self):
        self.assertFalse([i for i in self.ctx.ioc.values() if "observed" in i["source"]])

class WindowsProcess(unittest.TestCase):
    """Windows Security events carry their process (ECS process.*), with the real BOTS v3 message layouts."""
    ctx = Context()
    def enrich(self, code, msg):
        return enrich_record({"sourcetype": "windows_security", "host": "FYODOR-L", "computer": "FYODOR-L.froth.ly",
                              "event_code": code, "keywords": "Audit Success", "task_category": "x",
                              "event_time": "t", "raw": "x", "message": msg}, self.ctx)
    def test_process_creation(self):
        d = self.enrich("4688", "A new process has been created.\n\nCreator Subject:\n\tAccount Name:\t\tFYODOR-L$\n\n"
            "Process Information:\n\tNew Process ID:\t\t0x2d14\n\tNew Process Name:\tC:\\Windows\\System32\\net.exe\n"
            "\tCreator Process ID:\t0x250\n\tCreator Process Name:\tC:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n"
            "\tProcess Command Line:\tnet user /add svcvnc\n\nToken Elevation Type indicates ...")
        p = d["process"]
        self.assertEqual((p["name"], p["pid"], p["command_line"]), ("net.exe", 0x2d14, "net user /add svcvnc"))
        self.assertEqual((p["parent"]["name"], p["parent"]["pid"]), ("powershell.exe", 0x250))
    def test_connection_pid_is_decimal(self):
        d = self.enrich("5156", "The Windows Filtering Platform has permitted a connection.\n\nApplication Information:\n"
            "\tProcess ID:\t\t1752\n\tApplication Name:\t\\device\\harddiskvolume4\\windows\\system32\\svchost.exe\n\n"
            "Network Information:\n\tDirection:\t\tOutbound\n\tSource Address:\t\t192.168.105.215\n")
        self.assertEqual((d["process"]["name"], d["process"]["pid"]), ("svchost.exe", 1752))
        self.assertEqual(d["network"]["direction"], "outbound")
    def test_exit_and_privilege_use(self):
        d = self.enrich("4689", "A process has exited.\n\nSubject:\n\tAccount Name:\t\tBGIST-L$\n\nProcess Information:\n"
            "\tProcess ID:\t0x688\n\tProcess Name:\tC:\\Windows\\System32\\svchost.exe\n\tExit Status:\t0x0")
        self.assertEqual((d["process"]["name"], d["process"]["pid"]), ("svchost.exe", 0x688))
        d = self.enrich("4673", "A privileged service was called.\n\nSubject:\n\tAccount Name:\t\tBillyTun\n\nProcess:\n"
            "\tProcess ID:\t0x250\n\tProcess Name:\tC:\\Windows\\System32\\svchost.exe\n")
        self.assertEqual(d["process"]["name"], "svchost.exe"); self.assertEqual(d["user"]["name"], "BillyTun")
    def test_no_process_no_field(self):
        d = self.enrich("4720", "A user account was created.\n\nSubject:\n\tAccount Name:\t\tFyodorMalteskesko\n\n"
            "New Account:\n\tAccount Name:\t\tsvcvnc\n")
        self.assertNotIn("process", d); self.assertEqual(d["user"]["name"], "svcvnc")

class IdentitySources(unittest.TestCase):
    """Azure AD, Office 365, CloudTrail and AnyConnect VPN events (real BOTS v3 lines)."""
    ctx = Context()
    @classmethod
    def setUpClass(cls):
        P = load_parsers(); cls.docs = []
        for l in _lines(os.path.join(ROOT, "tests", "fixtures", "identity_samples.ndjson")):
            e = json.loads(l); lab = e["sourcetype"]
            m = P[lab].match(e["raw"]) if lab in P else None
            rec = {"sourcetype": lab, "host": e["host"], "event_time": e["event_time"], "raw": e["raw"],
                   "source_ip": "10.0.0.15", **({k: v for k, v in m.groupdict().items() if v} if m else {})}
            cls.docs.append(enrich_record(rec, cls.ctx))
    def find(self, ds, cond=lambda d: True):
        return next(d for d in self.docs if d["event"]["dataset"] == ds and cond(d))
    def test_all_parse_and_cloud_has_no_host(self):
        self.assertTrue(all(d["enrichment"]["parsed_ok"] for d in self.docs))
        for d in self.docs:
            if d["event"]["dataset"] != "cisco_asa":
                self.assertNotIn("host", d)                 # the collector is the observer, not a host
                self.assertIn("hostname", d["observer"])
    def test_azure_signin(self):
        d = self.find("azure_signin", lambda d: d["source"]["ip"] == "104.207.83.63")
        self.assertEqual((d["user"]["name"], d["user"]["email"]), (d["user"]["email"].split("@")[0], d["user"]["email"]))
        self.assertEqual(d["source"]["geo"]["country_iso_code"], "HK")
        self.assertIn("lat", d["source"]["geo"]["location"])
        self.assertEqual((d["event"]["category"], d["event"]["outcome"]), (["authentication"], "success"))
        f = self.find("azure_signin", lambda d: d["event"]["outcome"] == "failure")
        self.assertEqual((f["user"]["name"], f["source"]["ip"]), ("klagerfield", "199.66.91.253"))
        self.assertIn("expired", f["event"]["reason"])
    def test_o365_mail_rule(self):
        d = self.find("o365")
        self.assertEqual((d["event"]["action"], d["user"]["name"], d["source"]["ip"]), ("New-TransportRule", "fyodor", "199.66.91.253"))
        self.assertIn("BlindCopyTo=hyunki1984@naver.com", d["o365"]["parameters"])
    def test_cloudtrail_leaked_key(self):
        d = self.find("aws_cloudtrail")
        self.assertEqual((d["user"]["name"], d["cloudtrail"]["access_key_id"], d["cloud"]["provider"]),
                         ("web_admin", "AKIAJOGCDXJ5NW5PXUPA", "aws"))
        self.assertTrue(d["source"]["ip"])
    def test_vpn_session(self):
        d = self.find("cisco_asa")
        self.assertEqual(d["event"]["action"], "vpn-session-start")
        self.assertIn("authentication", d["event"]["category"])
        self.assertTrue(d["user"]["name"] and d["source"]["ip"] and d["vpn"]["assigned_ip"])
    def test_broken_json_is_not_parsed(self):
        d = enrich_record({"sourcetype": "aws_cloudtrail", "host": "x", "event_time": "t", "raw": "{not json"}, self.ctx)
        self.assertFalse(d["enrichment"]["parsed_ok"])

def _shapes(obj, path="", out=None):
    """field path -> set of kinds ('object' / 'scalar'), lists looked into."""
    out = {} if out is None else out
    if isinstance(obj, list):
        for x in obj: _shapes(x, path, out)
    elif isinstance(obj, dict):
        if path: out.setdefault(path, set()).add("object")
        for k, v in obj.items(): _shapes(v, f"{path}.{k}" if path else k, out)
    elif obj is not None:
        out.setdefault(path, set()).add("scalar")
    return out

class MappingConsistency(unittest.TestCase):
    """OpenSearch rejects a document when a field is an object in one place and a value in another
    (this broke real indexing once: vulnerability.capec). Check every field has one shape."""
    def test_every_field_has_one_shape_across_all_cves_and_events(self):
        ctx = Context()
        shapes = {}
        for cve in ctx.cve.values():
            _shapes({"vulnerability": [cve]}, out=shapes)
        sys.path.insert(0, ROOT)
        from tests.test_parsers import load_parsers, LABEL
        parsers = load_parsers()
        for line in _lines(os.path.join(ROOT, "tests", "fixtures", "bots_samples.ndjson")):
            row = json.loads(line); label = LABEL.get(row["sourcetype"])
            m = parsers[label].match(row["_raw"]) if label else None
            if not m: continue
            rec = {"sourcetype": label, "host": row["host"], "event_time": "t", "raw": row["_raw"],
                   **{k: v for k, v in m.groupdict().items() if v is not None}}
            _shapes(enrich_record(rec, ctx), out=shapes)
        mixed = {p: k for p, k in shapes.items() if len(k) > 1}
        self.assertEqual(mixed, {}, f"fields with both object and value shapes: {mixed}")

    def test_web_server_event_carries_all_its_cves(self):
        rec = {"sourcetype": "linux_auth", "host": "LINUX-SRV", "log_host": "ip-172-31-12-76", "process": "sshd",
               "message": "Invalid user admin from 121.18.238.115 port 5000", "event_time": "t", "raw": "x"}
        d = enrich_record(rec, Context())
        self.assertEqual({v["cve"] for v in d["vulnerability"]}, {"CVE-2017-5638", "CVE-2014-6271"})
        self.assertTrue(all(isinstance(c, dict) for v in d["vulnerability"] for c in v.get("capec", [])))

class Replay(unittest.TestCase):
    def test_event_ids_stable_and_unique_for_identical_lines(self):
        sys.path.insert(0, os.path.join(ROOT, "replay"))
        from replay import add_event_ids
        mk = lambda: [{"sourcetype": "cisco_asa", "host": "fw", "t": 1.0, "raw": "same"} for _ in range(3)]
        a, b = add_event_ids(mk()), add_event_ids(mk())
        self.assertEqual(len({e["event_id"] for e in a}), 3)          # identical lines stay distinct
        self.assertEqual([e["event_id"] for e in a], [e["event_id"] for e in b])   # same file -> same ids

if __name__ == "__main__": unittest.main()
