"""Network sensor gatekeeper: Kitsune scores every packet from Kafka 'packets' and decides what goes on.

  docker compose run --rm detection python kitsune_job.py [--dry-run]

  normal packet      stays at the sensor: only counted in the device's summary
  anomalous packet   forwarded to 'raw-logs' as source 'network_packets' (Fluent Bit -> enrichment ->
                     soc-enriched, like every other log), up to FORWARD_BUDGET per device and 30 minutes;
                     beyond that only counted (a flooding device would otherwise flood the SIEM)
  every 30 minutes   one 'network_summary' record per device (packets, anomalous, forwarded, protocols)
  device verdict     a device whose window has >= MIN_PACKETS anomalous packets that are >= MIN_SHARE of its
                     traffic raises an alert; its evidence is the forwarded packets (event ids in soc-enriched)

Kitsune (one model per capture) trains on the first 55,000 packets, sets its threshold on the next 45,000,
then detects. The job reads the topic from the beginning and stops after --idle seconds without packets;
running it again re-scores everything and overwrites the same events and alerts (deterministic ids).
Packets already seen (same capture, same or lower sequence number: the sensor was run twice) are skipped.

State in /app/state (= data/kitsune on the host):
  --save-model   after the run, keep the trained model + threshold: kitsune_<capture>.pkl
  --model        use that model instead of training (detects from the first packet, same threshold)
  outbox         every run writes what it forwarded and alerted to kitsune_outbox.jsonl
  --resend       send the last outbox again (to raw-logs and 'alerts') in seconds, without scoring:
                 for when something downstream (Fluent Bit, enrichment, OpenSearch) lost it
"""
import argparse, collections, csv, datetime as dt, hashlib, ipaddress, json, os, time
from alert_schema import make_alert, MAX_EVIDENCE, TEMPLATE
from kitsune_scorer import PacketScorer, source_of, kind_of

OS_URL = os.environ.get("OPENSEARCH_URL", "http://localhost:9200")
BROKERS = os.environ.get("KAFKA_BROKERS", "localhost:19092")
ASSETS = os.environ.get("ASSETS_CSV", "/app/assets.csv")
STATE = os.environ.get("KITSUNE_STATE", "/app/state")
SENSOR_HOST = os.environ.get("SENSOR_HOST", "NET-SENSOR")
IN_TOPIC, OUT_TOPIC, DST = "packets", "raw-logs", "alerts"
WINDOW = 1800                     # seconds of capture time
MIN_PACKETS, MIN_SHARE = 50, 0.10
FORWARD_BUDGET = 500              # anomalous packets forwarded per device and window (+ the last one)
TECHNIQUES = {"arp-request": ("T1018", "discovery"), "tcp/23": ("T1110", "credential-access"),
              "tcp/2323": ("T1110", "credential-access")}

def is_ip(v):
    try:
        ipaddress.ip_address(v); return True
    except ValueError:
        return False

def iso(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

def event_id(*parts):
    """Same form as the replay's ids: 24 hex characters, stable for the same packet or summary."""
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:24]

def load_criticality(path=ASSETS):
    """IP -> asset criticality from enrichment/data/assets.csv (the same inventory enrichment uses)."""
    crit = {}
    if os.path.exists(path):
        with open(path) as f:
            for r in csv.DictReader(line for line in f if not line.startswith("#")):
                if r.get("ip"):
                    crit[r["ip"].strip()] = int(r.get("criticality") or 0)
    return crit

def packet_record(p, rmse, threshold):
    """What the sensor forwards for one anomalous packet: the packet fields plus Kitsune's verdict."""
    rec = {k: v for k, v in p.items() if k not in ("sensor",)}
    rec.update({"kitsune.rmse": round(rmse, 6), "kitsune.threshold": round(threshold, 6), "kind": kind_of(p)})
    return rec

def envelope(eid, sourcetype, t, record, sensor_ip):
    """Same envelope as every replayed log line (replay/replay.py), so Fluent Bit treats it the same."""
    return {"event_id": eid, "sourcetype": sourcetype, "host": SENSOR_HOST, "source_ip": sensor_ip,
            "event_time": iso(t), "raw": json.dumps(record, separators=(",", ":"))}

class Gate:
    """Per (capture, device, window): counts, protocols, and what was forwarded."""
    def __init__(self, forward=lambda env: None, criticality=None):
        self.forward, self.crit = forward, criticality or {}
        self.open, self.first_time, self.current = {}, {}, {}

    def add(self, p, rmse, anomalous, threshold):
        cap, t = p.get("capture", "capture"), float(p["frame.time_epoch"])
        t0 = self.first_time.setdefault(cap, t)
        w = int((t - t0) // WINDOW)
        src = source_of(p)
        k = (cap, src, w)
        st = self.open.get(k)
        if st is None:
            st = self.open[k] = {"packets": 0, "anomalous": 0, "kinds": collections.Counter(), "evidence": [],
                                 "forwarded": 0, "max_rmse": 0.0, "threshold": threshold, "sensor": p.get("sensor"),
                                 "start": t, "end": t, "last": None}
        st["packets"] += 1; st["end"] = t
        if anomalous:
            st["anomalous"] += 1
            st["kinds"][kind_of(p)] += 1
            st["max_rmse"] = max(st["max_rmse"], rmse)
            if st["forwarded"] < FORWARD_BUDGET:
                self._send(st, p, rmse, threshold)
            else:
                st["last"] = (p, rmse, threshold)       # forwarded when the window closes
        if w == self.current.get(cap):
            return []
        self.current[cap] = w            # a new window began: the earlier ones of this capture are complete
        return [self._close(key) for key in [key for key in self.open if key[0] == cap and key[2] < w]]

    def _send(self, st, p, rmse, threshold):
        eid = event_id("network_packets", p.get("capture"), p.get("seq"))
        t = float(p["frame.time_epoch"])
        self.forward(envelope(eid, "network_packets", t, packet_record(p, rmse, threshold), p.get("sensor")))
        st["forwarded"] += 1
        doc = {"@timestamp": iso(t), "asset": {"max_criticality": self.crit.get(source_of(p), 0)},
               "event": {"original": f"{kind_of(p)} {source_of(p)} -> {p.get('ip.dst') or p.get('ipv6.dst') or p.get('arp.dst.proto_ipv4') or p.get('eth.dst')} "
                                     f"len {p.get('frame.len')} rmse {rmse:.3f} (capture {p.get('capture')}, packet {p.get('seq')})"}}
        if len(st["evidence"]) < MAX_EVIDENCE - 1:
            st["evidence"].append((eid, doc))
        else:
            st["evidence_last"] = (eid, doc)

    def _close(self, key):
        st = self.open.pop(key)
        if st["last"]:                                   # the window's last anomalous packet, past the budget
            self._send(st, *st["last"]); st["last"] = None
        cap, src, w = key
        rec = {"capture": cap, "device": src, "window_start": iso(st["start"]), "window_end": iso(st["end"]),
               "packets": st["packets"], "anomalous": st["anomalous"], "forwarded": st["forwarded"],
               "protocols": "; ".join(f"{k}={n}" for k, n in st["kinds"].most_common(8)),
               "kitsune.threshold": round(st["threshold"], 6)}
        self.forward(envelope(event_id("network_summary", cap, src, w), "network_summary", st["end"], rec, st["sensor"]))
        return key, st

    def close_all(self):
        return [self._close(key) for key in list(self.open)]

def alert_for(key, st):
    cap, src, _ = key
    if st["anomalous"] < MIN_PACKETS or st["anomalous"] / st["packets"] < MIN_SHARE:
        return None
    share = st["anomalous"] / st["packets"]
    top = st["kinds"].most_common(3)
    techs = [TECHNIQUES[k] for k, _ in top if k in TECHNIQUES]
    events = st["evidence"] + ([st["evidence_last"]] if st.get("evidence_last") else [])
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
               "forwarded_packets": st["forwarded"], "protocols": dict(st["kinds"].most_common(8)),
               "threshold": round(st["threshold"], 6)},
        sample=[d["event"]["original"] for _, d in events[:3]], event_count=st["anomalous"])

def run(packets, forward=lambda env: None, on_alert=lambda alert: None, progress=lambda n, phases: None,
        scorer=PacketScorer, criticality=None, return_scorers=False, scorer_for=None):
    """packets: iterable of packet dicts in capture order. -> (alerts, packets seen, thresholds, gate stats)."""
    scorers, alerts, n = {}, [], 0
    stats = collections.Counter()
    def fwd(env):
        stats[env["sourcetype"]] += 1; forward(env)
    gate = Gate(fwd, criticality)
    def emit(closed):
        for key, st in closed:
            a = alert_for(key, st)
            if a:
                alerts.append(a); on_alert(a)
    last_seq = {}
    for p in packets:
        cap = p.get("capture", "capture")
        seq = p.get("seq")
        if seq is not None:               # the sensor ran twice / the topic holds a capture more than once:
            if seq <= last_seq.get(cap, -1):  # time would jump back and every device would look abnormal
                stats["duplicate_skipped"] += 1
                continue
            last_seq[cap] = seq
        if cap not in scorers:            # not setdefault(): that would build a model for every packet
            scorers[cap] = scorer_for(cap) if scorer_for else scorer()
        sc = scorers[cap]
        rmse, anomalous = sc.score(p)
        emit(gate.add(p, rmse, anomalous, sc.threshold or 0.0))
        n += 1
        if n % 50000 == 0:
            progress(n, {c: s.phase for c, s in scorers.items()})
    emit(gate.close_all())
    out = (alerts, n, {c: s.threshold for c, s in scorers.items()}, dict(stats))
    return out + (scorers,) if return_scorers else out

def model_path(capture):
    return os.path.join(STATE, f"kitsune_{capture}.pkl")

def resend(path, forward, write_alerts):
    """Send a saved outbox again: forwarded events to Kafka, alerts to OpenSearch."""
    events = alerts = 0
    with open(path) as f:
        for line in f:
            rec = json.loads(line)
            if rec["kind"] == "event":
                forward(rec["envelope"]); events += 1
            else:
                write_alerts([rec["alert"]]); alerts += 1
    return events, alerts

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="score and print, forward and write nothing")
    ap.add_argument("--idle", type=int, default=60, help="stop after this many seconds without packets")
    ap.add_argument("--save-model", action="store_true", help="keep the trained model in the state folder")
    ap.add_argument("--model", action="store_true", help="use the saved model (no training)")
    ap.add_argument("--resend", action="store_true", help="send the last outbox again, no scoring")
    a = ap.parse_args()
    outbox = os.path.join(STATE, "kitsune_outbox.jsonl")
    from kafka import KafkaConsumer, KafkaProducer
    producer, es = None, None
    if not a.dry_run:
        from opensearchpy import OpenSearch
        from opensearchpy.helpers import bulk
        producer = KafkaProducer(bootstrap_servers=BROKERS, value_serializer=lambda v: json.dumps(v).encode(), linger_ms=50)
        es = OpenSearch(hosts=[OS_URL])
        es.indices.put_index_template(name="alerts", body=TEMPLATE)
    def write_alerts(alerts):
        if es and alerts:
            bulk(es, ({"_index": DST, "_id": al["alert_id"], "_source": al} for al in alerts))
    if a.resend:
        if not os.path.exists(outbox):
            raise SystemExit(f"no outbox at {outbox}: run the job once first")
        events, alerts = resend(outbox, lambda env: producer and producer.send(OUT_TOPIC, env), write_alerts)
        if producer:
            producer.flush()
        print(f"resent {events} forwarded events -> '{OUT_TOPIC}' and {alerts} alert(s) -> '{DST}' from {outbox}")
        return

    consumer = KafkaConsumer(IN_TOPIC, bootstrap_servers=BROKERS, group_id=None, enable_auto_commit=False,
                             auto_offset_reset="earliest", consumer_timeout_ms=a.idle * 1000,
                             value_deserializer=lambda v: json.loads(v))
    os.makedirs(STATE, exist_ok=True)
    box = None if a.dry_run else open(outbox + ".tmp", "w")
    def forward(env):
        if producer:
            producer.send(OUT_TOPIC, env)
        if box:
            box.write(json.dumps({"kind": "event", "envelope": env}) + "\n")
    def on_alert(alert):
        print(f"  {alert['rule']['level']:7} {alert['window']['start'][:19]} {alert['rule']['title']}", flush=True)
    def make(cap="mirai"):                # one scorer per capture: the saved model if asked for, else a new one
        if a.model:
            path = model_path(cap)
            if not os.path.exists(path):
                raise SystemExit(f"no saved model at {path}: run once with --save-model")
            print(f"using saved model {path}", flush=True)
            return PacketScorer.load(path)
        return PacketScorer()
    t0 = time.time()
    progress = lambda n, ph: print(f"{n} packets, {time.time() - t0:.0f}s, phase {ph}", flush=True)
    alerts, n, thresholds, stats, scorers = run((m.value for m in consumer), forward, on_alert, progress,
                                                scorer_for=make, criticality=load_criticality(), return_scorers=True)
    if producer:
        producer.flush()
    if box:
        for al in alerts:
            box.write(json.dumps({"kind": "alert", "alert": al}) + "\n")
        box.close(); os.replace(outbox + ".tmp", outbox)
    if a.save_model:
        for cap, sc in scorers.items():
            sc.save(model_path(cap)); print(f"model saved: {model_path(cap)}")
    kept = stats.get("network_packets", 0)
    print(f"{n} packets scored in {time.time() - t0:.0f}s; thresholds {thresholds}")
    if stats.get("duplicate_skipped"):
        print(f"WARNING: skipped {stats['duplicate_skipped']} packets already seen (the capture is in the topic more "
              f"than once: the sensor was run twice). Harmless, but see RUNBOOK 17.3 to clean the topic.")
    print(f"gate: {n - kept} packets stayed at the sensor, {kept} anomalous packets and "
          f"{stats.get('network_summary', 0)} device summaries forwarded ({100 * (1 - kept / n) if n else 0:.2f}% reduction)")
    write_alerts(alerts)
    print(f"{len(alerts)} alert(s)" + ("" if a.dry_run else f" -> '{DST}'; forwarded events -> '{OUT_TOPIC}' -> soc-enriched; "
                                       f"outbox {outbox}"))

if __name__ == "__main__":
    main()
