"""Kitsune (Mirsky et al., NDSS 2018) as a live scorer: one packet record in, one anomaly score out.

A packet record carries the fields a network sensor exports (tshark field names, the same 19 the authors
use): frame.time_epoch, frame.len, eth.src/dst, ip.src/dst, tcp/udp ports, icmp.type, arp.*, ipv6.src/dst.
Kitsune learns as it goes:
  packets 1 .. FM_GRACE            learn the feature map (which of the 100 statistics go together)
  .. FM_GRACE + AD_GRACE           train the autoencoder ensemble on (assumed normal) traffic
  .. + CALIBRATION                 score normal traffic to set the alert threshold (a percentile)
  then                             score every packet; above the threshold = anomalous
The core is vendored, unchanged (detection/kitsune/README.md).
"""
import os, pickle, sys
import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "kitsune"))
import netStat as ns                       # noqa: E402  (vendored Kitsune core)
from KitNET.KitNET import KitNET           # noqa: E402

FIELDS = ["frame.time_epoch", "frame.len", "eth.src", "eth.dst", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport",
          "udp.srcport", "udp.dstport", "icmp.type", "icmp.code", "arp.opcode", "arp.src.hw_mac",
          "arp.src.proto_ipv4", "arp.dst.hw_mac", "arp.dst.proto_ipv4", "ipv6.src", "ipv6.dst"]

def stats_args(p):
    """Packet record -> netStat.updateGetStats() arguments; the same mapping as Kitsune's TSV reader."""
    g = lambda k: p.get(k) or ""
    ip_type, src_ip, dst_ip = np.nan, "", ""
    if g("ip.src"):
        src_ip, dst_ip, ip_type = g("ip.src"), g("ip.dst"), 0
    elif g("ipv6.src"):
        src_ip, dst_ip, ip_type = g("ipv6.src"), g("ipv6.dst"), 1
    src_proto = g("tcp.srcport") + g("udp.srcport")
    dst_proto = g("tcp.dstport") + g("udp.dstport")
    src_mac, dst_mac = g("eth.src"), g("eth.dst")
    if src_proto == "":                    # layer 2 / 3 protocols
        if g("arp.opcode"):
            src_proto = dst_proto = "arp"
            src_ip, dst_ip, ip_type = g("arp.src.proto_ipv4"), g("arp.dst.proto_ipv4"), 0
        elif g("icmp.type"):
            src_proto = dst_proto = "icmp"
            ip_type = 0
        elif src_ip + src_proto + dst_ip + dst_proto == "":
            src_ip, dst_ip = src_mac, dst_mac
    return ip_type, src_mac, dst_mac, src_ip, src_proto, dst_ip, dst_proto, int(g("frame.len") or 0), float(g("frame.time_epoch"))

def source_of(p):
    """Who sent the packet, for alert grouping: IPv4/IPv6 source, ARP sender, else the MAC."""
    return p.get("ip.src") or p.get("ipv6.src") or p.get("arp.src.proto_ipv4") or p.get("eth.src") or "unknown"

def kind_of(p):
    """Short protocol label for summaries: arp, icmp, tcp/23, udp/53, ipv6 ..."""
    if p.get("arp.opcode"):
        return "arp-request" if p.get("arp.opcode") == "1" else "arp-reply"
    if p.get("tcp.dstport"):
        return f"tcp/{p['tcp.dstport']}"
    if p.get("udp.dstport"):
        return f"udp/{p['udp.dstport']}"
    if p.get("icmp.type"):
        return "icmp"
    return "ipv6" if p.get("ipv6.src") else "other"

class PacketScorer:
    def __init__(self, max_ae=10, fm_grace=5000, ad_grace=50000, calibration=45000, percentile=99.9):
        self.nstat = ns.netStat(np.nan, 100000000000, 100000000000)
        self.net = KitNET(len(self.nstat.getNetStatHeaders()), max_ae, fm_grace, ad_grace)
        self.train_end = fm_grace + ad_grace
        self.calib_end = self.train_end + calibration
        self.percentile = percentile
        self.seen = 0
        self._calib = []
        self.threshold = None

    warmup = 0

    @property
    def phase(self):
        if self.seen < self.warmup:
            return "warm-up"
        return "train" if self.seen <= self.train_end else "calibrate" if self.threshold is None else "detect"

    def score(self, p):
        """-> (rmse, anomalous). rmse is 0 while training; anomalous is only ever True in the detect phase."""
        x = self.nstat.updateGetStats(*stats_args(p))
        rmse = float(self.net.process(x))
        self.seen += 1
        if self.seen <= self.train_end or self.seen <= self.warmup:
            return rmse, False
        if self.threshold is None:
            if rmse > 0:
                self._calib.append(rmse)
            if self.seen >= self.calib_end:
                self.threshold = float(np.percentile(self._calib, self.percentile))
                self._calib = []
            return rmse, False
        return rmse, rmse >= self.threshold

    # ---- export / import: train once, then detect from the first packet with the same model and threshold
    def save(self, path):
        """Trained ensemble + threshold (not the traffic statistics: those restart with each run)."""
        if self.threshold is None:
            raise ValueError("not trained and calibrated yet")
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path + ".tmp", "wb") as f:
            pickle.dump({"net": self.net, "threshold": self.threshold, "percentile": self.percentile,
                         "trained_packets": self.train_end, "calibration_end": self.calib_end}, f)
        os.replace(path + ".tmp", path)

    @classmethod
    def load(cls, path):
        """A scorer in detect mode from packet one. Only load files this job wrote (pickle runs code)."""
        with open(path, "rb") as f:
            m = pickle.load(f)
        sc = cls.__new__(cls)
        sc.nstat = ns.netStat(np.nan, 100000000000, 100000000000)
        sc.net, sc.threshold, sc.percentile = m["net"], m["threshold"], m["percentile"]
        sc.train_end = sc.calib_end = -1            # no training, no calibration: the threshold is the saved one
        # but the traffic statistics start empty: flag nothing until they have seen as many packets as the
        # original run trained and calibrated on (with empty statistics every device looks unusual)
        sc.warmup = m["calibration_end"]
        sc.seen, sc._calib = 0, []
        sc.loaded_from = path
        return sc
