"""Network sensor detector (detection/kitsune_job.py, kitsune_scorer.py)."""
import contextlib, io, os, random, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "detection")]
try:
    import numpy, scipy  # noqa: F401
    import kitsune_scorer as S, kitsune_job as J
    from alert_schema import validate
except ImportError:
    S = None

def pkt(seq, t, src, dst, dport=None, arp=False, mac=None, length=60):
    p = {"capture": "test", "seq": seq, "sensor": "10.0.0.16", "frame.time_epoch": f"{t:.6f}", "frame.len": str(length),
         "eth.src": mac or "aa:aa:aa:aa:aa:01", "eth.dst": "bb:bb:bb:bb:bb:01"}
    if arp:
        p.update({"arp.opcode": "1", "arp.src.hw_mac": p["eth.src"], "arp.src.proto_ipv4": src, "arp.dst.proto_ipv4": dst})
    else:
        p.update({"ip.src": src, "ip.dst": dst, "tcp.srcport": "40000", "tcp.dstport": str(dport or 443)})
    return p

@unittest.skipIf(S is None, "numpy / scipy not installed")
class Mapping(unittest.TestCase):
    def test_like_kitsunes_tsv_reader(self):
        a = S.stats_args(pkt(0, 1.0, "10.0.0.1", "10.0.0.2", dport=23))
        self.assertEqual(a[0], 0); self.assertEqual((a[3], a[4], a[5], a[6]), ("10.0.0.1", "40000", "10.0.0.2", "23"))
        b = S.stats_args(pkt(1, 1.0, "10.0.0.9", "10.0.0.5", arp=True))
        self.assertEqual((b[3], b[4], b[5], b[6]), ("10.0.0.9", "arp", "10.0.0.5", "arp"))
        self.assertEqual(S.kind_of(pkt(1, 1.0, "10.0.0.9", "10.0.0.5", arp=True)), "arp-request")
        self.assertEqual(S.source_of(pkt(0, 1.0, "10.0.0.1", "10.0.0.2")), "10.0.0.1")

@unittest.skipIf(S is None, "numpy / scipy not installed")
class Windows(unittest.TestCase):
    def feed(self, flags):
        w = J.Windows(); closed = []
        for i, (src, anomalous) in enumerate(flags):
            closed += w.add(pkt(i, 1000.0 + i, src, "10.0.0.2"), 1.0 if anomalous else 0.1, anomalous, 0.5)
        closed += w.add(pkt(len(flags), 1000.0 + J.WINDOW + 1, "10.0.0.3", "10.0.0.2"), 0.1, False, 0.5)  # next window
        return closed
    def test_device_that_changed_behaviour_alerts(self):
        closed = self.feed([("10.0.0.110", True)] * 60 + [("10.0.0.115", i < 5) for i in range(100)])
        alerts = [a for a in (J.alert_for(k, st) for k, st in closed) if a]
        self.assertEqual([a["entity"]["source_ip"] for a in alerts], ["10.0.0.110"])
        a = alerts[0]
        self.assertEqual(validate(a), [])
        self.assertEqual((a["event_count"], a["anomalous_packets"], a["rule"]["level"]), (60, 60, "high"))
    def test_few_odd_packets_or_small_share_do_not_alert(self):
        closed = self.feed([("10.0.0.7", True)] * 40 + [("10.0.0.8", i < 60) for i in range(1000)])
        self.assertEqual([a for a in (J.alert_for(k, st) for k, st in closed) if a], [])
    def test_evidence_is_a_capped_sample_but_count_is_full(self):
        closed = self.feed([("10.0.0.110", True)] * 250)
        a = J.alert_for(*closed[0])
        self.assertEqual((a["event_count"], len(a["evidence"]["event_ids"])), (250, 100))
        self.assertEqual(a["evidence"]["event_ids"][-1], "test:249")        # window ends at the last anomalous packet
        self.assertTrue(a["window"]["end"].startswith("1970-01-01T00:20:49"))
        self.assertEqual(validate(a), [])

@unittest.skipIf(S is None, "numpy / scipy not installed")
class EndToEnd(unittest.TestCase):
    def test_scan_after_normal_traffic_is_detected(self):
        rnd = random.Random(1); packets = []; t = 1000.0
        for i in range(1500):                      # normal: a few devices talking to a few servers
            t += 0.5; src = f"10.0.0.{rnd.randint(1, 4)}"
            packets.append(pkt(i, t, src, f"10.0.1.{rnd.randint(1, 3)}", dport=rnd.choice([443, 53, 80]),
                               mac="aa:aa:aa:aa:aa:0" + src[-1], length=rnd.randint(60, 120)))
        for i in range(1500, 1800):                # one device ARP-scans the network
            t += 0.01
            packets.append(pkt(i, t, "10.0.0.9", f"10.0.2.{i % 250}", arp=True, mac="aa:aa:aa:aa:aa:09"))
        small = lambda: S.PacketScorer(fm_grace=100, ad_grace=900, calibration=400, percentile=99.0)
        with contextlib.redirect_stdout(io.StringIO()):          # KitNET prints its training phases
            alerts, n, th = J.run(packets, scorer=small)
        self.assertEqual(n, 1800)
        self.assertTrue(th["test"] > 0)
        self.assertEqual([a["entity"]["source_ip"] for a in alerts], ["10.0.0.9"])
        self.assertIn("arp-request", alerts[0]["protocols"])
        self.assertIn("T1018", alerts[0]["rule"]["technique"])

if __name__ == "__main__":
    unittest.main()
