"""python3 -m unittest tests.test_incidents   (no third-party packages needed)"""
import os, sys, unittest, types
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "detection"))
for m in ("opensearchpy", "opensearchpy.helpers"):          # incidents.py imports them at top; not needed for the pure logic
    sys.modules.setdefault(m, types.ModuleType(m))
sys.modules["opensearchpy"].OpenSearch = object
sys.modules["opensearchpy.helpers"].scan = sys.modules["opensearchpy.helpers"].bulk = None
import incidents

def alert(i, rule, level, ip, start, end, crit=4, tech=None, ioc=(), ev=None, count=None):
    ev = ev or [f"e{i}"]                 # like make_alert: count = evidence, unless evidence is a capped sample
    return {"alert_id": str(i), "rule": {"name": rule, "title": rule.upper(), "level": level, "technique": tech or [], "tactic": []},
            "entity": {"source_ip": ip, "host": "web1"}, "window": {"start": start, "end": end}, "event_count": count or len(ev),
            "max_criticality": crit, "ioc": list(ioc), "evidence": {"event_ids": ev, "sample": [f"raw{i}"]}}

class T(unittest.TestCase):
    def test_two_rules_same_ip_merge_and_escalate(self):
        a = [alert(1, "ssh_bruteforce", "high", "1.1.1.1", "2018-08-20T10:00:00Z", "2018-08-20T10:05:00Z", tech=["T1110"]),
             alert(2, "ioc_activity", "medium", "1.1.1.1", "2018-08-20T10:02:00Z", "2018-08-20T10:06:00Z", ioc=["1.1.1.1"])]
        inc = incidents.build_all(a)
        self.assertEqual(len(inc), 1)
        i = inc[0]; self.assertEqual(i["alert_count"], 2); self.assertEqual(i["technique"], ["T1110"])
        self.assertEqual(i["priority"]["score"], 5); self.assertEqual(i["priority"]["label"], "high")   # 3 +1 corroboration +1 crit
    def test_low_singleton_not_escalated(self):
        self.assertEqual(incidents.build_all([alert(1, "fw_deny_persistent", "low", "192.168.9.20", "2018-08-20T10:00:00Z", "2018-08-20T11:00:00Z")]), [])
    def test_medium_singleton_not_escalated(self):
        self.assertEqual(incidents.build_all([alert(1, "ioc_activity", "medium", "2.2.2.2", "2018-08-20T10:00:00Z", "2018-08-20T10:01:00Z")]), [])
    def test_far_apart_alerts_do_not_merge(self):
        a = [alert(1, "ssh_bruteforce", "high", "1.1.1.1", "2018-08-20T10:00:00Z", "2018-08-20T10:05:00Z"),
             alert(2, "ssh_bruteforce", "high", "1.1.1.1", "2018-08-20T14:00:00Z", "2018-08-20T14:05:00Z")]
        self.assertEqual(len(incidents.build_all(a)), 2)
    def test_compromise_raises_to_critical(self):
        a = [alert(1, "ssh_bruteforce", "high", "1.1.1.1", "2018-08-20T10:00:00Z", "2018-08-20T10:05:00Z", crit=0)]
        i = incidents.build_all(a, lambda k, s, e: True)[0]
        self.assertEqual(i["priority"]["label"], "high"); self.assertTrue(i["compromise_indicator"])   # 3 + 2 = 5
        i2 = incidents.build_all(a + [alert(2, "ioc_activity", "medium", "1.1.1.1", "2018-08-20T10:01:00Z", "2018-08-20T10:02:00Z", crit=0)], lambda k, s, e: True)[0]
        self.assertEqual(i2["priority"]["label"], "critical")
    def test_same_evidence_is_not_corroboration(self):
        # IOC rule fires on exactly the events the brute-force rule caught: one signal, not two
        a = [alert(1, "ssh_bruteforce", "high", "1.1.1.1", "2018-08-20T10:00:00Z", "2018-08-20T10:05:00Z", ev=["e1", "e2", "e3"]),
             alert(2, "ioc_activity", "medium", "1.1.1.1", "2018-08-20T10:00:00Z", "2018-08-20T10:05:00Z", ev=["e1", "e2", "e3"])]
        i = incidents.build_all(a)[0]
        self.assertFalse(i["corroborated"]); self.assertEqual(i["priority"]["score"], 4)   # 3 + crit, no corroboration bonus
    def test_same_evidence_medium_pair_not_escalated(self):
        a = [alert(1, "ioc_activity", "medium", "1.1.1.1", "2018-08-20T10:00:00Z", "2018-08-20T10:05:00Z", ev=["e1"]),
             alert(2, "web_error_burst", "low", "1.1.1.1", "2018-08-20T10:00:00Z", "2018-08-20T10:05:00Z", ev=["e1"])]
        self.assertEqual(incidents.build_all(a), [])
    def test_deterministic_id(self):
        a = [alert(1, "ssh_bruteforce", "high", "1.1.1.1", "2018-08-20T10:00:00Z", "2018-08-20T10:05:00Z")]
        self.assertEqual(incidents.build_all(a)[0]["incident_id"], incidents.build_all(a)[0]["incident_id"])
class Reporting(unittest.TestCase):
    def test_events_counted_once_and_short_title(self):
        def al(i, name, ev, rules=None, ind=None):
            a = alert(i, name, "high", None, "2018-08-20T10:00:00Z", "2018-08-20T10:05:00Z", ev=ev)
            a["entity"] = {"host": "H"}
            if rules: a["matched_rules"] = [{"title": r} for r in rules]
            if ind: a["indicators"] = ind
            return a
        g = [al(1, "process_behavior", ["e1", "e2", "e3"], ind={"encoded_powershell": 2, "masquerading_name": 1}),
             al(2, "sigmahq", ["e1", "e2"], rules=["Empire Launch", "UAC Bypass"]),
             al(3, "sigmahq", ["e3"], rules=["UAC Bypass", "Fodhelper"]),
             al(4, "win_account_created", ["w1"])]
        inc = incidents.build_all(g)[0]
        self.assertEqual(inc["event_count"], 4)                       # e1,e2,e3,w1 - not 3+2+1+1
        self.assertEqual(inc["title"].count("SigmaHQ"), 1)
        self.assertIn("SigmaHQ: Empire Launch (+2 rules)", inc["title"])
        self.assertIn("Suspicious process behavior (encoded_powershell, masquerading_name)", inc["title"])

    def test_events_beyond_capped_evidence_are_counted(self):
        # network sensor: 566,000 anomalous packets, 100 kept as evidence per alert
        g = [alert(1, "network_anomaly", "high", "192.168.2.110", "2018-10-25T07:00:00Z", "2018-10-25T07:29:59Z",
                   ev=[f"p{i}" for i in range(100)], count=186062),
             alert(2, "network_anomaly", "high", "192.168.2.110", "2018-10-25T07:30:00Z", "2018-10-25T07:59:59Z",
                   ev=[f"q{i}" for i in range(100)], count=380068)]
        self.assertEqual(incidents.build_all(g)[0]["event_count"], 186062 + 380068)

    def test_priority_explains_itself(self):
        a = [alert(1, "ssh_bruteforce", "high", "1.1.1.1", "2018-08-20T10:00:00Z", "2018-08-20T10:05:00Z", ev=["e1"]),
             alert(2, "ioc_activity", "medium", "1.1.1.1", "2018-08-20T10:02:00Z", "2018-08-20T10:06:00Z", ev=["e2"])]
        p = incidents.build_all(a)[0]["priority"]
        self.assertEqual(sum(f["points"] for f in p["factors"]), p["score"])
        self.assertTrue(p["factors"][0]["reason"].startswith("highest alert level: high"))
        self.assertTrue(any("corroborated" in f["reason"] for f in p["factors"]))

if __name__ == "__main__": unittest.main()
