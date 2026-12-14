"""Check every regex in fluent-bit/parsers.conf against real BOTS sample lines.

Run from the repo root:  python3 -m unittest tests.test_parsers -v
(Python's `re` stands in for Fluent Bit's Onigmo; named groups are translated.)
"""
import json, os, re, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# our label for each BOTS sourcetype (same mapping as tools/bots/extract_bots.py)
LABEL = {"cisco:asa": "cisco_asa", "WinEventLog:Security": "windows_security",
         "linux_secure": "linux_auth", "access_combined": "apache_access",
         "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational": "sysmon"}

def load_parsers():
    with open(os.path.join(ROOT, "fluent-bit", "parsers.conf")) as f:
        txt = f.read()
    out = {}
    for blk in re.findall(r"\[PARSER\](.*?)(?=\[PARSER\]|\Z)", txt, re.S):
        name = re.search(r"Name\s+(\S+)", blk).group(1)
        rx = re.search(r"Regex\s+(.*)", blk).group(1).strip()
        out[name] = re.compile(rx.replace("(?<", "(?P<"))
    return out

class ParserTests(unittest.TestCase):
    def test_real_samples_parse(self):
        parsers = load_parsers()
        path = os.path.join(ROOT, "tests", "fixtures", "bots_samples.ndjson")
        checked = 0
        with open(path) as f:
            lines = f.readlines()
        for line in lines:
            row = json.loads(line)
            label = LABEL.get(row["sourcetype"])
            if not label:
                continue
            self.assertIsNotNone(parsers[label].match(row["_raw"]),
                                 f"{label} failed on: {row['_raw'][:80]!r}")
            checked += 1
        self.assertGreater(checked, 0)

    def test_syslog_variants(self):
        p = load_parsers()
        for t in ['<166>Aug 20 2018 15:18:00 FW : %ASA-6-302013: Built',
                  'Aug 20 2018 15:18:00: %ASA-4-106023: Deny tcp',
                  '2018-08-20T15:18:00+00:00 FW %ASA-6-305012: Teardown']:
            self.assertIsNotNone(p["cisco_asa"].match(t), t)
        for t in ['<38>Aug 20 15:13:47 h sshd[1]: Failed password',
                  '2018-08-20T15:13:47.123456+00:00 h sudo: session opened']:
            self.assertIsNotNone(p["linux_auth"].match(t), t)

    def test_windows_optional_user_sid_lines(self):
        p = load_parsers()["windows_security"]
        raw = ("08/20/2018 03:01:26 AM\nLogName=Security\nSourceName=VSSAudit\nEventCode=8222\n"
               "EventType=0\nType=Information\nComputerName=BSTOLL-L.froth.ly\nUser=SYSTEM\n"
               "Sid=S-1-5-18\nSidType=1\nTaskCategory=x\nOpCode=Info\nRecordNumber=1\n"
               "Keywords=Audit Success, Classic\nMessage=ok")
        self.assertEqual(p.match(raw).group("event_code"), "8222")

if __name__ == "__main__":
    unittest.main()
