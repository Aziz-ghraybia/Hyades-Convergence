"""Every detector produces alerts in the one shared format (detection/alert_schema.py)."""
import os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "detection")]
import alert_schema as A, engine, process_model as M, sigmahq_job as H
from sigma_inmem import load_rules
from tests.test_process_model import sysmon_docs

def hit(i, t, **src):
    return {"_id": f"e{i}", "_source": {"@timestamp": t, "event": {"original": f"raw{i}"}, "asset": {"max_criticality": 2}, **src}}

class EveryDetector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rules = {r["meta"]["name"]: r for r in engine.load_rules(os.path.join(ROOT, "detection", "rules"))}
        acct = hit(1, "2018-08-20T10:08:17.000Z", host={"name": "FYODOR-L.froth.ly"}, user={"name": "svcvnc"},
                   winlog={"actor": {"user": "FyodorMalteskesko"}})
        ssh = [hit(10 + i, f"2018-08-20T10:0{i}:00Z", source={"ip": "5.101.40.81"}, host={"name": "mars"}) for i in range(4)]
        cls.sigma = engine.evaluate(rules["win_account_created"], [acct]) + engine.evaluate(rules["ssh_bruteforce"], ssh)
        docs = [(i, d) for i, d in sysmon_docs() if d["event"]["code"] == "1"]
        cls.model = M.run(docs)[0]
        cls.sigmahq = H.build_alerts(H.evaluate(load_rules(H.RULES_DIR)[0], docs))

    def test_all_alerts_valid(self):
        alerts = self.sigma + self.model + self.sigmahq
        self.assertTrue(self.sigma and self.model and self.sigmahq)
        for a in alerts:
            self.assertEqual(A.validate(a), [], f"{a['detector']}: {A.validate(a)}")

    def test_detector_names_and_ids(self):
        self.assertEqual({a["detector"] for a in self.sigma}, {"sigma-rules"})
        self.assertEqual({a["detector"] for a in self.model}, {"model:process_behavior"})
        self.assertEqual({a["detector"] for a in self.sigmahq}, {"sigmahq"})
        ids = [a["alert_id"] for a in self.sigma + self.model + self.sigmahq]
        self.assertEqual(len(ids), len(set(ids)))

    def test_user_is_the_account_concerned_actor_who_did_it(self):
        a = next(a for a in self.sigma if a["rule"]["name"] == "win_account_created")
        self.assertEqual((a["entity"]["user"], a["entity"]["actor"]), ("svcvnc", "FyodorMalteskesko"))

    def test_sysmon_sample_is_the_command_line(self):
        a = self.model[0]
        self.assertFalse(a["evidence"]["sample"][0].startswith("<Event"))

class Validator(unittest.TestCase):
    def good(self):
        return A.make_alert("x", {"name": "r", "title": "R", "level": "high", "technique": ["T1059.001"]},
                            [("e1", {"@timestamp": "2018-08-20T10:00:00Z"})], {"host": "h"}, created="2026-12-13T00:00:00Z")

    def test_good_alert_passes_and_is_deterministic(self):
        a, b = self.good(), self.good()
        self.assertEqual(A.validate(a), []); self.assertEqual(a["alert_id"], b["alert_id"])

    def test_same_second_same_host_different_events_do_not_collide(self):
        mk = lambda ev: A.make_alert("x", {"name": "r", "title": "R", "level": "high"},
                                     [(ev, {"@timestamp": "2018-08-20T10:00:00Z"})], {"host": "h"})
        self.assertNotEqual(mk("e1")["alert_id"], mk("e2")["alert_id"])

    def test_bad_alerts_are_caught(self):
        a = self.good(); a["rule"]["technique"] = ["1059"]
        self.assertTrue(any("technique" in p for p in A.validate(a)))
        a = self.good(); a["rule"]["level"] = "severe"
        self.assertTrue(any("level" in p for p in A.validate(a)))
        a = self.good(); a["entity"] = {"user": "u"}
        self.assertTrue(any("entity" in p for p in A.validate(a)))
        a = self.good(); del a["scores"]
        self.assertTrue(any("scores" in p for p in A.validate(a)))

    def test_extra_cannot_overwrite_core_fields(self):
        with self.assertRaises(ValueError):
            A.make_alert("x", {"name": "r", "title": "R", "level": "high"}, [("e1", {"@timestamp": "t"})],
                         {"host": "h"}, extra={"entity": {}})

if __name__ == "__main__":
    unittest.main()
