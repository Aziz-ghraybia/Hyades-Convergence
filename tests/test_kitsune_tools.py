"""Kitsune evaluation tools: pcap -> TSV conversion (tshark-compatible) and the per-packet Mirai labels."""
import os, struct, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools", "models", "kitsune"))
import pcap_to_tsv as P
try:
    import numpy  # noqa: F401
    import eval_kitsune as E
except ImportError:
    E = None

MAC_A, MAC_B = bytes.fromhex("3c330098eefd"), bytes.fromhex("408d5c4b9914")

def eth(dst, src, et, payload):
    return dst + src + struct.pack(">H", et) + payload

def ipv4(src, dst, proto, l4):
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0, bytes(src), bytes(dst))
    return hdr + l4

def arp(op, smac, sip, tmac, tip):
    return struct.pack(">HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, smac, bytes(sip), tmac, bytes(tip))

def pcap(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", 1540450842, 916172 + i, len(f), len(f)) + f
    return out

def frames():
    telnet = eth(MAC_A, MAC_B, 0x0800, ipv4([192, 168, 2, 107], [192, 168, 2, 110], 6, struct.pack(">HH", 57206, 23) + b"\0" * 16))
    req = eth(b"\xff" * 6, MAC_A, 0x0806, arp(1, MAC_A, [192, 168, 2, 110], b"\0" * 6, [192, 168, 2, 5]))
    rep = eth(MAC_A, MAC_B, 0x0806, arp(2, MAC_B, [192, 168, 2, 5], MAC_A, [192, 168, 2, 110]))
    icmp6 = eth(MAC_A, MAC_B, 0x86DD, struct.pack(">IHBB", 0x60000000, 8, 58, 255) + b"\xfe\x80" + b"\0" * 13 + b"\x01"
                + b"\xff\x02" + b"\0" * 13 + b"\x01" + bytes([136, 0]) + b"\0" * 6)
    dns = eth(MAC_A, MAC_B, 0x0800, ipv4([192, 168, 2, 1], [8, 8, 8, 8], 17, struct.pack(">HH", 5353, 53) + b"\0" * 4))
    return [dns, telnet, req, rep, icmp6]

class Convert(unittest.TestCase):
    def rows(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "t.pcap")
        open(p, "wb").write(pcap(frames()))
        return list(P.rows(p))
    def test_fields(self):
        dns, tel, req, rep, icmp6 = self.rows()
        self.assertEqual(len(tel), len(P.COLS))
        self.assertEqual(tel[0], "1540450842.916173")
        self.assertEqual((tel[2], tel[4], tel[5], tel[6], tel[7]), ("40:8d:5c:4b:99:14", "192.168.2.107", "192.168.2.110", "57206", "23"))
        self.assertEqual((dns[8], dns[9], dns[6]), ("5353", "53", ""))
        self.assertEqual((req[12], req[13], req[14], req[16]), ("1", "3c:33:00:98:ee:fd", "192.168.2.110", "192.168.2.5"))
        self.assertEqual((icmp6[17], icmp6[18]), ("fe80::1", "ff02::1"))
        self.assertEqual(icmp6[10], "")                     # tshark's icmp.type is ICMPv4 only

@unittest.skipIf(E is None, "numpy not installed")
class Labels(unittest.TestCase):
    def test_telnet_and_scanner_arp_are_attack(self):
        d = tempfile.mkdtemp(); p, t = os.path.join(d, "t.pcap"), os.path.join(d, "t.tsv")
        open(p, "wb").write(pcap(frames()))
        with open(t, "w") as f:
            f.write("\t".join(P.COLS) + "\n")
            for r in P.rows(p):
                f.write("\t".join(r) + "\n")
        y, after, onset, scanner = E.labels(t)
        self.assertEqual(onset, 1)
        self.assertEqual(scanner, "3c:33:00:98:ee:fd")
        self.assertEqual(list(y), [0, 1, 1, 1, 0])          # dns, telnet, scan request, reply to scanner, icmpv6
        self.assertEqual(list(after), [0, 1, 1, 1, 1])

if __name__ == "__main__":
    unittest.main()
