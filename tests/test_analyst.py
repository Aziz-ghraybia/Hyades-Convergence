"""Analyst console (analyst/): playbooks, reports, model-output checks, tickets, API.
Core tests need nothing extra; model and API tests need langchain-core / fastapi (else skipped)."""
import json, os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "analyst"))
os.environ["ANALYST_NO_AUTOSTART"] = "1"
import core
try:
    from langchain_core.language_models.fake_chat_models import FakeListChatModel
except ImportError:
    FakeListChatModel = None
try:
    from fastapi.testclient import TestClient
    import app as appmod
except ImportError:
    TestClient = None

def alert(i, detector, title, entity, tech, events=5):
    return {"alert_id": f"A{i}", "detector": detector, "rule": {"title": title, "level": "high", "technique": tech},
            "window": {"start": "2018-08-20T09:51:09Z", "end": "2018-08-20T09:58:07Z"}, "entity": entity,
            "event_count": events, "evidence": {"event_ids": ["e1"], "sample": ["sign-in success"]}}

ALERTS = [alert(1, "model:ueba", "Unusual activity for bgist from 104.207.83.63 (HK)", {"user": "bgist", "source_ip": "104.207.83.63"}, ["T1078.004"])]
INCIDENT = {"incident_id": "INC-ABC123", "title": "Account misuse: bgist - 104.207.83.63", "priority": {"label": "critical", "score": 6},
            "window": {"start": "2018-08-20T09:51:09Z", "end": "2018-08-20T09:58:07Z"}, "entity": {"source_ip": "104.207.83.63"},
            "technique": ["T1078", "T1078.004", "T9999"], "alert_ids": ["A1"], "event_count": 57, "compromise_indicator": True}
D3FEND = {"D3-NI", "D3-ITF", "D3-OTF", "D3-AL", "D3-MFA", "D3-SPP", "D3-CDP", "D3-CR", "D3-CRO", "D3-PT", "D3-ST", "D3-EAL",
          "D3-EDL", "D3-SJA", "D3-UAP", "D3-EF", "D3-FA", "D3-FHRA",
          "D3-DNSDL"}   # DNS Denylisting, checked on d3fend.mitre.org 2026-12-14

class Playbooks(unittest.TestCase):
    def test_library_uses_only_verified_d3fend_ids(self):
        used = {d for k, v in core.PLAYBOOKS.items() if not k.startswith("_about") for s in v["steps"] for d in s["d3fend"]}
        self.assertTrue(used <= D3FEND, used - D3FEND)
        for k, v in core.PLAYBOOKS.items():
            if not k.startswith("_about"):
                self.assertTrue(all(s["phase"] in core.PHASE_ORDER for s in v["steps"]), k)
    def test_lookup_fills_placeholders_and_dedupes(self):
        ctx = core.incident_context(INCIDENT, ALERTS)
        steps, used = core.playbook_for(ctx["techniques"], ctx)
        self.assertEqual(used, ["T1078", "_default"])                 # T1078.004 -> T1078 once; T9999 -> default
        text = " ".join(s["text"] for s in steps)
        self.assertIn("bgist", text); self.assertIn("104.207.83.63", text); self.assertNotIn("{", text)
        self.assertEqual([s["phase"] for s in steps], sorted((s["phase"] for s in steps), key=core.PHASE_ORDER.get))

class Explain(unittest.TestCase):
    def test_techniques_named_and_linked(self):
        t = core.technique("T1078.004")
        if core.ATTACK:
            self.assertIn("Cloud Accounts", t["name"]); self.assertIn("initial-access", t["tactics"])
        self.assertEqual(t["url"], "https://attack.mitre.org/techniques/T1078/004/")
    def test_alert_reasons_and_intel_rows(self):
        a = dict(ALERTS[0], signals={"impossible_travel": 1, "new_ip": 2},
                 intel={"checked_at": "t", "mode": "live", "reputation": {"verdict": "suspicious"},
                        "indicators": [{"indicator": "104.207.83.63", "provider": "abuseipdb", "verdict": "suspicious",
                                        "score": 34, "details": {"totalReports": 12, "countryCode": "HK"}}]})
        x = core.explain(INCIDENT, [a])
        self.assertEqual(x["alerts"][0]["reasons"][:2], ["new ip (2 events)", "impossible travel (1 event)"])
        self.assertIn("UEBA", x["alerts"][0]["about"])
        row = x["intel"]["rows"][0]
        self.assertEqual((row["provider"], row["verdict"], x["intel"]["overall"]), ("abuseipdb", "suspicious", "suspicious"))
        self.assertIn("totalReports=12", row["details"])
        self.assertIsNotNone(core.explain(INCIDENT, ALERTS)["intel"]["note"])        # not looked up yet: says so

class Reports(unittest.TestCase):
    def test_template_report_without_model(self):
        r = core.build_report(INCIDENT, ALERTS)
        self.assertEqual(r["generated_by"], "template")
        self.assertIn("model:ueba raised", r["summary"]); self.assertIn("104.207.83.63", r["summary"])
        self.assertIn("T1078 Valid Accounts", r["summary"]) if core.ATTACK else None
        self.assertGreater(r["summary"].count("\n"), 1)                     # one fact per line
        self.assertTrue(r["playbook"])
    def test_parse_json_tolerates_fences(self):
        self.assertEqual(core.parse_json('```json\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(core.parse_json('Here: {"a": 2} done'), {"a": 2})
    def test_ticket_keeps_analyst_fields_on_regeneration(self):
        t1 = core.make_ticket(INCIDENT, core.build_report(INCIDENT, ALERTS))
        t1["status"] = "in_progress"; t1["analyst_notes"] = [{"at": "x", "text": "called bgist"}]
        t2 = core.make_ticket(INCIDENT, core.build_report(INCIDENT, ALERTS), t1)
        self.assertEqual((t2["ticket_id"], t2["status"], len(t2["analyst_notes"]), t2["created"]),
                         ("TKT-ABC123", "in_progress", 1, t1["created"]))

GOOD = {"summary": "The account bgist was signed into from 104.207.83.63 in Hong Kong; the session succeeded and produced 57 events.",
        "playbook": [{"phase": "containment", "text": "End bgist's sessions and lock the account.", "d3fend": ["D3-ST", "D3-AL"]},
                     {"phase": "containment", "text": "Block 104.207.83.63.", "d3fend": ["D3-ITF", "D3-XYZ"]}], "notes": ["Check OneDrive."]}

@unittest.skipIf(FakeListChatModel is None, "langchain-core not installed")
class ModelOutputChecks(unittest.TestCase):
    def report(self, text):
        return core.build_report(INCIDENT, ALERTS, FakeListChatModel(responses=[text]))
    def test_good_output_used_and_unknown_d3fend_dropped(self):
        r = self.report(json.dumps(GOOD))
        self.assertTrue(r["generated_by"].startswith("llm:"))
        self.assertEqual([s["d3fend"] for s in r["playbook"]], [["D3-ST", "D3-AL"], ["D3-ITF"]])
        self.assertTrue(any("D3-XYZ" in c for c in r["checks"]))
    def test_invented_ip_falls_back_to_template(self):
        bad = dict(GOOD, summary="The attacker at 6.6.6.6 used bgist from Hong Kong and did many things over the morning.")
        r = self.report(json.dumps(bad))
        self.assertEqual(r["generated_by"], "template"); self.assertIn("6.6.6.6", r["checks"][0])
    def test_unparsable_output_falls_back(self):
        r = self.report("Sure! Here is your ticket.")
        self.assertEqual(r["generated_by"], "template"); self.assertIn("not used", r["checks"][0])

@unittest.skipIf(TestClient is None or FakeListChatModel is None, "fastapi / langchain-core not installed")
class Api(unittest.TestCase):
    def client(self, responses=None):
        store = core.MemoryStore([INCIDENT], ALERTS)
        llm = FakeListChatModel(responses=responses) if responses else None
        return TestClient(appmod.create_app(store, llm, use_env_llm=False)), store
    def test_flow(self):
        c, store = self.client([json.dumps(GOOD)])
        self.assertEqual(c.get("/").status_code, 200)
        self.assertEqual([i["incident_id"] for i in c.get("/api/incidents").json()], ["INC-ABC123"])
        store.incidents["INC-ABC123"]["rules"] = ["ueba", "win_account_created"]
        self.assertEqual(c.get("/api/incidents").json()[0]["detectors"], ["model:ueba", "sigma-rules"])   # for the filter
        self.assertEqual(c.patch("/api/tickets/INC-ABC123", json={"status": "closed"}).status_code, 404)   # no ticket yet
        t = c.post("/api/incidents/INC-ABC123/ticket").json()
        self.assertTrue(t["report"]["generated_by"].startswith("llm:"))
        u = c.patch("/api/tickets/INC-ABC123", json={"status": "false_positive", "note": "Known travel."}).json()
        self.assertEqual((u["status"], u["analyst_notes"][0]["text"]), ("false_positive", "Known travel."))
        self.assertEqual(c.patch("/api/tickets/INC-ABC123", json={"status": "done"}).status_code, 422)
        self.assertEqual(c.get("/api/incidents").json()[0]["ticket"]["status"], "false_positive")
        self.assertEqual(c.get("/api/incidents/NOPE").status_code, 404)

if __name__ == "__main__":
    unittest.main()
