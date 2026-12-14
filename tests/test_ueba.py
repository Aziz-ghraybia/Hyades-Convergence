"""UEBA detector (detection/ueba.py): each signal fires when it should and stays quiet when it should not."""
import os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "detection")]
import ueba, incidents
from alert_schema import validate

US, HK, CA = {"lat": 39.7, "lon": -105.0}, {"lat": 22.3, "lon": 114.1}, {"lat": 43.6, "lon": -79.6}
GEO = {"US": US, "HK": HK, "CA": CA}

def signin(n, t, user, ip, country=None, outcome="success", client=";Windows 10;Edge 17;"):
    d = {"@timestamp": f"2018-08-20T{t}Z", "event": {"dataset": "azure_signin", "action": "sign-in",
         "category": ["authentication"], "outcome": outcome},
         "user": {"name": user}, "source": {"ip": ip, "is_private": False}, "user_agent": {"original": client}}
    if country:
        d["source"]["geo"] = {"country_iso_code": country, "location": GEO[country]}
    return (f"e{n}", d)

def api(n, t, user, ip, outcome="success", action="DescribeInstances"):
    return (f"a{n}", {"@timestamp": f"2018-08-20T{t}Z", "event": {"dataset": "aws_cloudtrail", "action": action,
            "category": ["configuration"], "outcome": outcome}, "user": {"name": user},
            "cloudtrail": {"identity_type": "IAMUser"}, "source": {"ip": ip, "is_private": False},
            "user_agent": {"original": "Boto3"}})

def signals(events):
    _, scored = ueba.run(events)
    return {eid: set(sig) for eid, _, sig, _ in scored}

class Signals(unittest.TestCase):
    def test_no_history_no_novelty(self):
        s = signals([signin(1, "09:00:00", "ann", "1.1.1.1", "HK")])
        self.assertEqual(s["e1"], set())

    def test_stolen_password_from_abroad(self):
        ev = [signin(1, "09:50:00", "bob", "8.8.8.8", "US"), signin(2, "09:51:00", "bob", "9.9.9.9", "HK", client=";;aBrowser 3.5;")]
        self.assertTrue({"new_ip", "new_country", "impossible_travel"} <= signals(ev)["e2"])

    def test_same_country_jump_is_not_travel(self):
        ev = [signin(1, "09:00:00", "bob", "8.8.8.8", "US"), signin(2, "09:01:00", "bob", "8.8.4.4", "US")]
        self.assertNotIn("impossible_travel", signals(ev)["e2"])

    def test_returning_home_is_not_travel(self):
        ev = [signin(1, "09:00:00", "bob", "8.8.8.8", "US"), signin(2, "09:30:00", "bob", "9.9.9.9", "HK"),
              signin(3, "10:00:00", "bob", "8.8.8.8", "US")]
        self.assertNotIn("impossible_travel", signals(ev)["e3"])

    def test_country_from_geo_table_for_ip_without_geo(self):
        # VPN event of bob has no geolocation; another sign-in from the same /16 says US
        vpn = ("v1", {"@timestamp": "2018-08-20T09:00:00Z", "event": {"dataset": "cisco_asa", "action": "vpn-session-start",
                "category": ["authentication", "session"]}, "user": {"name": "bob"}, "source": {"ip": "107.77.1.1", "is_private": False}})
        ev = [vpn, signin(1, "08:00:00", "amy", "107.77.9.9", "US"), signin(2, "09:30:00", "bob", "9.9.9.9", "HK")]
        self.assertIn("new_country", signals(ev)["e2"])

    def test_one_ip_two_accounts(self):
        ev = [signin(1, "09:00:00", "bob", "9.9.9.9", "HK"), signin(2, "09:10:00", "eve", "8.8.8.8", "US"),
              signin(3, "10:00:00", "eve", "9.9.9.9", "HK")]
        self.assertIn("ip_shared_new_user", signals(ev)["e3"])

    def test_shared_office_ip_is_not_suspicious(self):
        ev = [signin(1, "09:00:00", "a", "5.5.5.5", "US"), signin(2, "09:00:00", "b", "5.5.5.5", "US"),
              signin(3, "09:05:00", "c", "6.6.6.6", "US"), signin(4, "09:10:00", "c", "5.5.5.5", "US")]
        self.assertNotIn("ip_shared_new_user", signals(ev)["e4"])

    def test_failures_then_success(self):
        ev = [signin(1, "11:42:00", "kev", "7.7.7.7", "CA", "failure"), signin(2, "11:43:00", "kev", "7.7.7.7", "CA", "failure"),
              signin(3, "11:43:30", "kev", "7.7.7.7", "CA")]
        self.assertIn("failures_then_success", signals(ev)["e3"])

    def test_key_from_three_networks_but_not_one_provider(self):
        many = [api(1, "09:16:00", "web", "35.1.1.1"), api(2, "09:16:10", "web", "139.1.1.1"), api(3, "09:16:20", "web", "82.1.1.1")]
        self.assertIn("key_many_ips", signals(many)["a3"])
        console = [api(1, "13:33:00", "btun", "68.133.1.1"), api(2, "13:33:10", "btun", "68.133.2.2"), api(3, "13:33:20", "btun", "68.133.3.3")]
        self.assertNotIn("key_many_ips", signals(console)["a3"])

    def test_service_roles_and_private_ips_ignored(self):
        role = api(1, "09:00:00", "AutoScaling", "1.2.3.4"); role[1]["cloudtrail"]["identity_type"] = "AssumedRole"
        private = signin(2, "09:00:00", "bob", "10.0.0.5"); private[1]["source"]["is_private"] = True
        _, scored = ueba.run([role, private])
        self.assertEqual(scored, [])

class Alerts(unittest.TestCase):
    def scenario(self):
        return [signin(1, "09:50:00", "bob", "8.8.8.8", "US"), signin(2, "09:51:00", "bob", "9.9.9.9", "HK"),
                signin(3, "09:52:00", "bob", "9.9.9.9", "HK"),
                signin(4, "10:40:00", "bob", "9.9.9.9", "HK"),                    # attacker comes back later
                signin(5, "09:00:00", "eve", "8.8.8.9", "US"), signin(6, "10:41:00", "eve", "9.9.9.9", "HK")]

    def test_alerts_valid_and_grouped_by_user_and_ip(self):
        alerts, _ = ueba.run(self.scenario())
        self.assertTrue(alerts)
        for a in alerts:
            self.assertEqual(validate(a), [])
            self.assertEqual(a["detector"], "model:ueba")
        first = min(alerts, key=lambda a: a["@timestamp"])
        self.assertEqual((first["entity"]["user"], first["entity"]["source_ip"], first["event_count"]), ("bob", "9.9.9.9", 2))
        self.assertEqual(first["rule"]["level"], "critical")
        self.assertEqual(first["outcomes"], {"success": 2})

    def test_attacker_returning_keeps_alerting(self):
        alerts, _ = ueba.run(self.scenario())
        later = [a for a in alerts if a["entity"]["user"] == "bob" and a["@timestamp"].startswith("2018-08-20T10:40")]
        self.assertEqual(len(later), 1)
        self.assertIn("continued_activity", later[0]["signals"])

    def test_incident_one_attacker_two_accounts(self):
        alerts, _ = ueba.run(self.scenario())
        incs = incidents.build_all(alerts)
        both = [i for i in incs if "bob" in i["title"] and "eve" in i["title"]]
        self.assertEqual(len(both), 1)
        self.assertEqual(both[0]["priority"]["label"], "critical")
        self.assertTrue(both[0]["compromise_indicator"])
        self.assertIn("account used successfully", both[0]["title"])

if __name__ == "__main__":
    unittest.main()
