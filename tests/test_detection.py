"""Run from repo root:  python3 -m unittest tests.test_detection -v   (needs: pip install pySigma pySigma-backend-opensearch pyyaml)"""
import os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "detection"))
import engine

def hit(i, t, ip="1.2.3.4", host="h1", **extra):
    src = {"@timestamp": t, "source": {"ip": ip}, "host": {"name": host}, "asset": {"max_criticality": 4},
           "event": {"original": f"raw{i}"}, **extra}
    return {"_id": str(i), "_source": src}

class T(unittest.TestCase):
    rules = {r["meta"]["name"]: r for r in engine.load_rules(os.path.join(ROOT, "detection", "rules"))}
    def test_all_rules_load_and_convert(self):
        self.assertEqual(set(self.rules), {"ssh_bruteforce", "win_logon_bruteforce", "win_account_created",
            "win_group_member_added", "ioc_activity", "fw_port_scan", "fw_deny_persistent", "web_error_burst"})
        self.assertIn("event.action:(ssh_failed_password OR ssh_invalid_user)", self.rules["ssh_bruteforce"]["query"])
        self.assertIn("http.response.status_code:>=400", self.rules["web_error_burst"]["query"])
        self.assertIsNone(self.rules["win_account_created"]["group_by"])      # standalone
        self.assertEqual(self.rules["ssh_bruteforce"]["meta"]["technique"], ["T1110"])
        self.assertEqual(self.rules["win_account_created"]["meta"]["technique"], ["T1136.001"])
    def test_threshold_and_burst_split(self):
        r = self.rules["ssh_bruteforce"]               # >=3 within 10 min, per source.ip
        hits = [hit(1, "2018-08-20T10:00:00Z"), hit(2, "2018-08-20T10:02:00Z"), hit(3, "2018-08-20T10:04:00Z"),   # burst A -> alert
                hit(4, "2018-08-20T12:00:00Z"), hit(5, "2018-08-20T12:30:00Z"),                                  # too sparse
                hit(6, "2018-08-20T10:01:00Z", ip="9.9.9.9")]                                                    # only 1 from this IP
        al = engine.evaluate(r, hits)
        self.assertEqual(len(al), 1)
        self.assertEqual(al[0]["event_count"], 3); self.assertEqual(al[0]["entity"]["source_ip"], "1.2.3.4")
        self.assertEqual(al[0]["rule"]["technique"], ["T1110"]); self.assertEqual(al[0]["max_criticality"], 4)
    def test_spread_out_burst_does_not_fire(self):
        r = self.rules["ssh_bruteforce"]   # events 8 min apart: chain is one 'burst' but no 10-min window holds 3
        hits = [hit(i, f"2018-08-20T10:{m:02d}:00Z") for i, m in enumerate((0, 8, 16, 24), 1)]
        self.assertEqual(engine.evaluate(r, hits), [])
    def test_standalone_one_alert_per_event_and_deterministic_id(self):
        r = self.rules["win_account_created"]
        hits = [hit(1, "2018-08-20T10:00:00Z"), hit(2, "2018-08-20T10:00:00Z")]
        a1, a2 = engine.evaluate(r, hits), engine.evaluate(r, hits)
        self.assertEqual(len(a1), 2); self.assertEqual([x["alert_id"] for x in a1], [x["alert_id"] for x in a2])
        self.assertNotEqual(a1[0]["alert_id"], a1[1]["alert_id"])
    def test_ioc_collected(self):
        r = self.rules["ioc_activity"]
        h = hit(1, "2018-08-20T10:00:00Z", threat={"ioc_match": True, "matches": [{"indicator": "1.2.3.4"}]})
        self.assertEqual(engine.evaluate(r, [h])[0]["ioc"], ["1.2.3.4"])
    def test_value_count_needs_distinct_ports(self):
        r = self.rules["fw_port_scan"]      # >=10 DISTINCT destination ports in 5 min
        def fw(i, sec, port): return hit(i, f"2018-08-20T10:{sec // 60:02d}:{sec % 60:02d}Z", destination={"port": port})
        same_port = [fw(i, i, 8443) for i in range(60)]                 # 60 denies, one port: not a scan
        scan = [fw(100 + i, i * 2, 1000 + i) for i in range(12)]         # 12 ports in 24 s: scan
        self.assertEqual(engine.evaluate(r, same_port), [])
        al = engine.evaluate(r, scan)
        self.assertEqual(len(al), 1); self.assertEqual(al[0]["distinct"]["count"], 12)
        self.assertEqual(al[0]["rule"]["technique"], ["T1046"])
if __name__ == "__main__": unittest.main()
