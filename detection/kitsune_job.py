"""Network anomaly detection: Kitsune over the packets a sensor sends to Kafka ('packets' topic).

  docker compose run --rm detection python kitsune_job.py [--dry-run]

Reads the topic from the beginning (one Kitsune model per capture: it trains on the first 55,000 packets,
sets its threshold on the next 45,000, then detects), and stops when no packet arrived for --idle seconds.
Running it again re-processes everything and overwrites the same alerts (deterministic ids).

Alerts: anomalous packets are grouped per sending device and 30-minute window of capture time. A window
becomes an alert when at least MIN_PACKETS of the device's packets are anomalous and they are at least
MIN_SHARE of its traffic: a device that changed behaviour, not single odd packets (when the network is
flooded, a few packets of every device look unusual). Evidence: the first 100 anomalous packets of the
window (99 first + the last one, so the alert window spans the whole activity), stored in
'packet-anomalies'; the alert carries the full counts.
"""
import argparse, collections, hashlib, ipaddress, json, os, time
from alert_schema import make_alert, MAX_EVIDENCE, TEMPLATE
from kitsune_scorer import PacketScorer, source_of, kind_of

OS_URL = os.environ.get("OPENSEARCH_URL", "http://localhost:9200")
BROKERS = os.environ.get("KAFKA_BROKERS", "localhost:19092")
TOPIC, DST, EVIDENCE = "packets", "alerts", "packet-anomalies"
WINDOW = 1800                     # seconds of capture time
MIN_PACKETS, MIN_SHARE = 50, 0.10
TECHNIQUES = {"arp-request": ("T1018", "discovery"), "tcp/23": ("T1110", "credential-access"),
              "tcp/2323": ("T1110", "credential-access")}
EVIDENCE_TEMPLATE = {"index_patterns": [EVIDENCE + "*"], "template": {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
    "mappings": {"properties": {"@timestamp": {"type": "date"}, "event": {"properties": {"id": {"type": "keyword"},
        "dataset": {"type": "keyword"}, "original": {"type": "text"}}}, "network": {"properties": {"protocol": {"type": "keyword"}}},
        "kitsune": {"properties": {"rmse": {"type": "float"}, "threshold": {"type": "float"}}}}}}}

def is_ip(v):
    try:
        ipaddress.ip_address(v); return True
    except ValueError:
        return False

def iso(t):
    import datetime as dt
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

def packet_doc(p, rmse, threshold):
    src, dst = source_of(p), p.get("ip.dst") or p.get("ipv6.dst") or p.get("arp.dst.proto_ipv4") or p.get("eth.dst")
    kind = kind_of(p)
    doc = {"@timestamp": iso(float(p["frame.time_epoch"])),
           "event": {"id": f"{p.get('capture', 'capture')}:{p.get('seq')}", "dataset": "network_packets",
                     "original": f"{kind} {src} -> {dst} len {p.get('frame.len')} (capture {p.get('capture')}, packet {p.get('seq')})"},
           "network": {"protocol": kind}, "kitsune": {"rmse": round(rmse, 6), "threshold": round(threshold, 6)},
           "observer": {"ip": p.get("sensor")}, "asset": {}}
    for side, v, mac in (("source", src, p.get("eth.src")), ("destination", dst, p.get("eth.dst"))):
        doc[side] = {"ip": v} if v and is_ip(v) else {}
        if mac:
            doc[side]["mac"] = mac
    return doc

class Windows:
    """Per (capture, device, window): packet counts, anomalous counts, protocols, evidence sample."""
    def __init__(self):
        self.open = {}
        self.first_time = {}
        self.current = {}

    def add(self, p, rmse, anomalous, threshold):
        cap, t = p.get("capture", "capture"), float(p["frame.time_epoch"])
        t0 = self.first_time.setdefault(cap, t)
        w = int((t - t0) // WINDOW)
        k = (cap, source_of(p), w)
        st = self.open.get(k)
        if st is None:
            st = self.open[k] = {"packets": 0, "anomalous": 0, "kinds": collections.Counter(), "sample": [],
                                 "max_rmse": 0.0, "threshold": threshold, "window": w, "capture": cap}
        st["packets"] += 1
        if anomalous:
            st["anomalous"] += 1
            st["kinds"][kind_of(p)] += 1
            st["max_rmse"] = max(st["max_rmse"], rmse)
            if len(st["sample"]) < MAX_EVIDENCE - 1:
                st["sample"].append(packet_doc(p, rmse, threshold))
            else:                            # keep the latest one too, so the alert window ends where the activity ends
                st["last"] = (p, rmse, threshold)
        if w == self.current.get(cap):
            return []
        self.current[cap] = w            # a new window began: the earlier ones of this capture are complete
        done = [key for key in self.open if key[0] == cap and key[2] < w]
        return [(key, self.open.pop(key)) for key in done]

    def close_all(self):
        out = list(self.open.items()); self.open = {}
        return out

def alert_for(key, st):
    cap, src, _ = key
    if st["anomalous"] < MIN_PACKETS or st["anomalous"] / st["packets"] < MIN_SHARE:
        return None
    share = st["anomalous"] / st["packets"]
    top = st["kinds"].most_common(3)
    techs = [TECHNIQUES[k] for k, _ in top if k in TECHNIQUES]
    docs = st["sample"] + ([packet_doc(*st["last"])] if st.get("last") else [])
    events = [(d["event"]["id"], d) for d in docs]
    return make_alert(
        "model:kitsune",
        {"id": "model-kitsune", "name": "network_anomaly",
         "title": f"Anomalous network behaviour from {src}: {share:.0%} of its packets ("
                  + ", ".join(f"{k} {n}" for k, n in top) + ")",
         "level": "high" if share >= 0.5 else "medium",
         "technique": [t for t, _ in techs], "tactic": [a for _, a in techs]},
        events, {"source_ip": src} if is_ip(src) else {"host": src},
        scores={"kitsune_max_rmse": round(st["max_rmse"], 4), "anomalous_share": round(share, 4)},
        extra={"capture": cap, "packets": st["packets"], "anomalous_packets": st["anomalous"],
               "protocols": dict(st["kinds"].most_common(8)), "threshold": round(st["threshold"], 6)},
        sample=[d["event"]["original"] for d in st["sample"][:3]], event_count=st["anomalous"])

def run(packets, on_alert=lambda alert, evidence: None, progress=lambda n, phases: None, scorer=PacketScorer):
    """packets: iterable of packet dicts in capture order. -> alerts. One scorer per capture."""
    scorers, win, alerts, n = {}, Windows(), [], 0
    def emit(closed):
        for key, st in closed:
            a = alert_for(key, st)
            if a:
                alerts.append(a)
                on_alert(a, st["sample"] + ([packet_doc(*st["last"])] if st.get("last") else []))
    for p in packets:
        cap = p.get("capture", "capture")
        if cap not in scorers:            # not setdefault(): that would build a model for every packet
            scorers[cap] = scorer()
        sc = scorers[cap]
        rmse, anomalous = sc.score(p)
        emit(win.add(p, rmse, anomalous, sc.threshold or 0.0))
        n += 1
        if n % 50000 == 0:
            progress(n, {c: s.phase for c, s in scorers.items()})
    emit(win.close_all())
    return alerts, n, {c: s.threshold for c, s in scorers.items()}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--idle", type=int, default=60, help="stop after this many seconds without packets")
    a = ap.parse_args()
    from kafka import KafkaConsumer
    consumer = KafkaConsumer(TOPIC, bootstrap_servers=BROKERS, group_id=None, enable_auto_commit=False,
                             auto_offset_reset="earliest", consumer_timeout_ms=a.idle * 1000,
                             value_deserializer=lambda v: json.loads(v))
    es = None
    if not a.dry_run:
        from opensearchpy import OpenSearch
        from opensearchpy.helpers import bulk
        es = OpenSearch(hosts=[OS_URL])
        es.indices.put_index_template(name="alerts", body=TEMPLATE)
        es.indices.put_index_template(name=EVIDENCE, body=EVIDENCE_TEMPLATE)
    def on_alert(alert, evidence):
        print(f"  {alert['rule']['level']:7} {alert['window']['start'][:19]} {alert['rule']['title']}", flush=True)
        if es:
            bulk(es, [{"_index": EVIDENCE, "_id": d["event"]["id"], "_source": d} for d in evidence]
                     + [{"_index": DST, "_id": alert["alert_id"], "_source": alert}])
    t0 = time.time()
    progress = lambda n, ph: print(f"{n} packets, {time.time() - t0:.0f}s, phase {ph}", flush=True)
    alerts, n, thresholds = run((m.value for m in consumer), on_alert, progress)
    print(f"{n} packets scored in {time.time() - t0:.0f}s; thresholds {thresholds}; {len(alerts)} alert(s)"
          + ("" if a.dry_run else f" -> '{DST}', evidence -> '{EVIDENCE}'"))

if __name__ == "__main__":
    main()
