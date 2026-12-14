"""In-memory Sigma evaluation (detection/sigma_inmem.py) and the SigmaHQ job, on real BOTS fixtures."""
import os, sys, tempfile, textwrap, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "detection")]
import sigma_inmem as S, sigmahq_job as H
from tests.test_process_model import sysmon_docs

RULE = textwrap.dedent("""
    title: Test encoded PowerShell from a browser
    id: 11111111-2222-3333-4444-555555555555
    status: test
    level: high
    tags: [attack.execution, attack.t1059.001]
    logsource: {category: process_creation, product: windows}
    detection:
      selection_img: {Image|endswith: '\\\\powershell.exe'}
      selection_cli: {CommandLine|contains|windash: ' -enc '}
      selection_parent: {ParentImage|endswith: ['\\\\browser_broker.exe', '\\\\winword.exe']}
      filter: {CommandLine|re: '(?i)allowed-script'}
      condition: all of selection_* and not filter
    """)

def rule_from(text):
    d = tempfile.mkdtemp(); p = os.path.join(d, "r.yml")
    with open(p, "w") as fh:
        fh.write(text)
    rules, skipped = S.load_rules(d)
    return rules[0]

class InMemorySigma(unittest.TestCase):
    def test_semantics(self):
        r = rule_from(RULE)
        self.assertEqual((r.level, r.techniques, r.tactics), ("high", ["T1059.001"], ["execution"]))
        hit = {"Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\POWERSHELL.EXE",
               "CommandLine": "powershell -noP /ENC SQBmAC", "ParentImage": r"C:\Windows\System32\browser_broker.exe"}
        self.assertTrue(r.matches(hit))                                         # case-insensitive, windash '/'
        self.assertFalse(r.matches({**hit, "ParentImage": r"C:\Windows\explorer.exe"}))
        self.assertFalse(r.matches({**hit, "CommandLine": hit["CommandLine"] + " allowed-script"}))   # filter
        self.assertFalse(r.matches({k: v for k, v in hit.items() if k != "CommandLine"}))      # missing field

    def test_long_values_match(self):
        r = rule_from(RULE)
        long_cmd = "powershell -enc " + "A" * 18000                             # stagers are 10-18 KB
        self.assertTrue(r.matches({"Image": r"x\powershell.exe", "CommandLine": long_cmd, "ParentImage": r"x\winword.exe"}))

    def test_shipped_rule_set_loads_completely(self):
        rules, skipped = S.load_rules(H.RULES_DIR)
        self.assertGreater(len(rules), 1000); self.assertEqual(skipped, [])
        self.assertTrue(all(S.LEVELS[r.level] >= S.LEVELS["medium"] for r in rules))
        self.assertFalse([r for r in rules if r.title.startswith("Recon Command Output Piped To Findstr")])

class SigmaHQJob(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules, _ = S.load_rules(H.RULES_DIR)

    def test_real_attack_event_matches_named_rules(self):
        docs = [(i, d) for i, d in sysmon_docs() if d["event"]["code"] == "1"]
        matched = {d["process"]["name"].lower(): [r.title for r in rs] for _, d, rs in H.evaluate(self.rules, docs)}
        self.assertTrue(any("New User Created Via Net.EXE" in t for t in matched.get("net.exe", [])))
        self.assertNotIn("findstr.exe", matched)                                 # benign fixture stays quiet

    def test_alert_shape_and_level(self):
        docs = [(i, d) for i, d in sysmon_docs() if d["event"]["code"] == "1"]
        alerts = H.build_alerts(H.evaluate(self.rules, docs))
        self.assertTrue(alerts)
        a = alerts[0]
        self.assertEqual((a["rule"]["name"], a["detector"]), ("sigmahq", "sigmahq"))
        self.assertIn(a["rule"]["level"], ("medium", "high", "critical"))
        self.assertTrue(a["matched_rules"] and all({"id", "title", "level", "events"} <= set(m) for m in a["matched_rules"]))
        self.assertTrue(all(t.startswith("T") for t in a["rule"]["technique"]))

    def test_sysmon_docs_carry_original_field_names(self):
        d = next(d for _, d in sysmon_docs() if d["event"]["code"] == "1")
        self.assertIn("CommandLine", d["winlog"]["event_data"]); self.assertIn("ParentImage", d["winlog"]["event_data"])

if __name__ == "__main__":
    unittest.main()
