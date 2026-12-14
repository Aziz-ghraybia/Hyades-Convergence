"""Network sensor detector (detection/kitsune_job.py, kitsune_scorer.py)."""
import contextlib, io, json, os, random, sys, tempfile, unittest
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
class Gate(unittest.TestCase):
    def feed(self, flags, crit=None):
        sent = []
        g = J.Gate(sent.append, crit); closed = []
        for i, (src, anomalous) in enumerate(flags):
            closed += g.add(pkt(i, 1000.0 + i, src, "10.0.0.2"), 1.0 if anomalous else 0.1, anomalous, 0.5)
        closed += g.add(pkt(len(flags), 1000.0 + J.WINDOW + 1, "10.0.0.3", "10.0.0.2"), 0.1, False, 0.5)  # next window
        return closed, sent
    def test_device_that_changed_behaviour_alerts(self):
        closed, sent = self.feed([("10.0.0.110", True)] * 60 + [("10.0.0.115", i < 5) for i in range(100)], {"10.0.0.110": 4})
        alerts = [a for a in (J.alert_for(k, st) for k, st in closed) if a]
        self.assertEqual([a["entity"]["source_ip"] for a in alerts], ["10.0.0.110"])
        a = alerts[0]
        self.assertEqual(validate(a), [])
        self.assertEqual((a["event_count"], a["anomalous_packets"], a["rule"]["level"], a["max_criticality"]), (60, 60, "high", 4))
        # evidence = forwarded packets, by the same event ids that enrichment will index
        fwd = {e["event_id"] for e in sent if e["sourcetype"] == "network_packets"}
        self.assertTrue(set(a["evidence"]["event_ids"]) <= fwd)
    def test_only_anomalous_packets_go_on_plus_one_summary_per_device(self):
        closed, sent = self.feed([("10.0.0.110", True)] * 60 + [("10.0.0.115", i < 5) for i in range(100)])
        kinds = [e["sourcetype"] for e in sent]
        self.assertEqual(kinds.count("network_packets"), 65)           # 60 + 5 anomalous, 95 normal stayed
        self.assertEqual(kinds.count("network_summary"), 2)
        summ = [json.loads(e["raw"]) for e in sent if e["sourcetype"] == "network_summary"]
        self.assertEqual({(x["device"], x["packets"], x["anomalous"]) for x in summ}, {("10.0.0.110", 60, 60), ("10.0.0.115", 100, 5)})
        env = sent[0]
        self.assertEqual(set(env), {"event_id", "sourcetype", "host", "source_ip", "event_time", "raw"})
        self.assertEqual(len(env["event_id"]), 24)
    def test_few_odd_packets_or_small_share_do_not_alert(self):
        closed, _ = self.feed([("10.0.0.7", True)] * 40 + [("10.0.0.8", i < 60) for i in range(1000)])
        self.assertEqual([a for a in (J.alert_for(k, st) for k, st in closed) if a], [])
    def test_budget_caps_forwarding_but_not_counts(self):
        closed, sent = self.feed([("10.0.0.110", True)] * (J.FORWARD_BUDGET + 300))
        a = J.alert_for(*closed[0])
        fwd = [e for e in sent if e["sourcetype"] == "network_packets"]
        self.assertEqual(len(fwd), J.FORWARD_BUDGET + 1)                # budget + the window's last packet
        self.assertEqual((a["event_count"], len(a["evidence"]["event_ids"])), (J.FORWARD_BUDGET + 300, 100))
        self.assertEqual(a["evidence"]["event_ids"][-1], fwd[-1]["event_id"])   # window ends at the last packet
        self.assertTrue(a["window"]["end"].startswith("1970-01-01T00:29:59"))
        self.assertEqual(json.loads([e for e in sent if e["sourcetype"] == "network_summary"][0]["raw"])["forwarded"],
                         J.FORWARD_BUDGET + 1)
        self.assertEqual(validate(a), [])

@unittest.skipIf(S is None, "numpy / scipy not installed")
class EndToEnd(unittest.TestCase):
    def stream(self):
        rnd = random.Random(1); packets = []; t = 1000.0
        for i in range(1500):
            t += 0.5; src = f"10.0.0.{rnd.randint(1, 4)}"
            packets.append(pkt(i, t, src, f"10.0.1.{rnd.randint(1, 3)}", dport=rnd.choice([443, 53, 80]),
                               mac="aa:aa:aa:aa:aa:0" + src[-1], length=rnd.randint(60, 120)))
        for i in range(1500, 1800):
            t += 0.01
            packets.append(pkt(i, t, "10.0.0.9", f"10.0.2.{i % 250}", arp=True, mac="aa:aa:aa:aa:aa:09"))
        return packets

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
            alerts, n, th, stats = J.run(packets, scorer=small)
        self.assertEqual(n, 1800)
        self.assertTrue(th["test"] > 0)
        self.assertEqual([a["entity"]["source_ip"] for a in alerts], ["10.0.0.9"])
        self.assertIn("arp-request", alerts[0]["protocols"])
        self.assertIn("T1018", alerts[0]["rule"]["technique"])
        self.assertLess(stats["network_packets"], 400)                  # the 1,500 normal packets stayed
        # the sensor runs twice: the topic holds the capture twice; the second copy must change nothing
        with contextlib.redirect_stdout(io.StringIO()):
            alerts2, n2, _, stats2 = J.run(packets + packets, scorer=small)
        self.assertEqual((n2, stats2["duplicate_skipped"]), (1800, 1800))
        self.assertEqual([a["alert_id"] for a in alerts2], [a["alert_id"] for a in alerts])

    def test_saved_model_detects_without_training(self):
        packets = self.stream()
        small = lambda: S.PacketScorer(fm_grace=100, ad_grace=900, calibration=400, percentile=99.0)
        with contextlib.redirect_stdout(io.StringIO()):
            alerts, _, th, _, scorers = J.run(packets, scorer=small, return_scorers=True)
        path = os.path.join(tempfile.mkdtemp(), "kitsune_test.pkl")
        scorers["test"].save(path)
        loaded = S.PacketScorer.load(path)
        self.assertEqual((loaded.phase, loaded.threshold, loaded.warmup), ("warm-up", th["test"], 1400))
        with contextlib.redirect_stdout(io.StringIO()):
            alerts2, n2, th2, _ = J.run(packets, scorer_for=lambda cap: S.PacketScorer.load(path))
        self.assertEqual(th2["test"], th["test"])
        self.assertEqual([a["alert_id"] for a in alerts2], [a["alert_id"] for a in alerts])   # same result, no training

    def test_resend_sends_the_outbox_again(self):
        d = tempfile.mkdtemp(); box = os.path.join(d, "outbox.jsonl")
        env = {"event_id": "e" * 24, "sourcetype": "network_packets", "raw": "{}"}
        with open(box, "w") as f:
            f.write(json.dumps({"kind": "event", "envelope": env}) + "\n")
            f.write(json.dumps({"kind": "alert", "alert": {"alert_id": "ALR-1"}}) + "\n")
        sent, written = [], []
        self.assertEqual(J.resend(box, sent.append, written.extend), (1, 1))
        self.assertEqual((sent, [a["alert_id"] for a in written]), ([env], ["ALR-1"]))

if __name__ == "__main__":
    unittest.main()
