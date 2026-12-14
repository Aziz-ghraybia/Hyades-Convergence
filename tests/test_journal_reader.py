"""journal_reader on a tiny synthetic journal built with the same record layout as BOTS v3."""
import gzip, os, struct, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools", "bots"))
from journal_reader import read_journal, JournalError

def v(n):
    out = b""
    while True:
        b = n & 0x7F; n >>= 7
        if n: out += bytes([b | 0x80])
        else: return out + bytes([b])

def text(op, s):
    return bytes([op]) + v(len(s)) + s

def event(raw, sub=0):
    body = b"\x00" * 8 + v(0) + v(0) + v(1534777617) + v(sub) + v(1) + v(0x10) + v(2) + raw
    return b"\x29" + v(len(body)) + body

class JournalReader(unittest.TestCase):
    def write(self, data):
        f = tempfile.NamedTemporaryFile(suffix=".gz", delete=False); f.close()
        with gzip.open(f.name, "wb") as g:
            g.write(data)
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_records_dictionaries_state_and_events(self):
        data = (b"\x0a" + b"\x01" * 17
                + text(0x03, b"host::FYODOR-L") + text(0x04, b"source::WinEventLog:Security")
                + text(0x05, b"sourcetype::WinEventLog:Security")
                + b"\x1f" + v(1) + v(1) + v(1) + struct.pack("<I", 1534759697)
                + text(0x06, b"punct") + b"\x00" + b"\x09" + v(4) + b"\x01\x02\x03\x04"
                + event(b"EventCode=4720\nsvcvnc", sub=247000)
                + text(0x03, b"host::BSTOLL-L") + b"\x19" + v(2) + struct.pack("<I", 1534759700)
                + event(b"second"))
        ev = list(read_journal(self.write(data)))
        self.assertEqual(len(ev), 2)
        self.assertEqual((ev[0]["host"], ev[0]["sourcetype"], ev[0]["raw"]), ("FYODOR-L", "WinEventLog:Security", "EventCode=4720\nsvcvnc"))
        self.assertAlmostEqual(ev[0]["time"], 1534759697.247)
        self.assertEqual((ev[1]["host"], ev[1]["sourcetype"], ev[1]["time"]), ("BSTOLL-L", "WinEventLog:Security", 1534759700))

    def test_unknown_opcode_stops_with_offset(self):
        with self.assertRaises(JournalError) as cm:
            list(read_journal(self.write(b"\x0a" + b"\x01" * 17 + b"\x7f")))
        self.assertIn("offset 18", str(cm.exception))

if __name__ == "__main__":
    unittest.main()
