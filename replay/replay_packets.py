"""Network sensor: send packet records to Kafka topic 'packets', one JSON message per packet.

Input is a tshark-fields TSV (header line = field names), e.g. Kitsune's Mirai capture converted with
tools/models/kitsune/pcap_to_tsv.py. Each message: {"capture", "seq", "sensor", <field>: <value>, ...}
with empty fields left out. Packets keep their order (one partition key per capture).

  python /app/replay_packets.py --file /data/kitsune/mirai.tsv --capture mirai            # as fast as possible
  python /app/replay_packets.py --file /data/kitsune/mirai.tsv --capture mirai --speed 4  # 4x real time
"""
import argparse, csv, json, os, sys, time

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--capture", required=True, help="name of this capture, part of every packet id")
    ap.add_argument("--brokers", default=os.environ.get("KAFKA_BROKERS", "redpanda:9092"))
    ap.add_argument("--topic", default="packets")
    ap.add_argument("--speed", type=float, default=0.0, help="time compression; 0 = no pacing")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    producer = None
    if not a.dry_run:
        from kafka import KafkaProducer
        producer = KafkaProducer(bootstrap_servers=a.brokers, value_serializer=lambda v: json.dumps(v).encode(),
                                 key_serializer=lambda k: k.encode(), linger_ms=50, batch_size=262144)
    sensor = os.environ.get("SOURCE_IP", "0.0.0.0")
    sent, start, t0 = 0, time.time(), None
    with open(a.file) as f:
        reader = csv.reader(f, delimiter="\t")
        header = next(reader)
        for seq, row in enumerate(reader):
            if a.limit and seq >= a.limit:
                break
            msg = {"capture": a.capture, "seq": seq, "sensor": sensor, **{k: v for k, v in zip(header, row) if v}}
            if a.speed:
                t = float(msg["frame.time_epoch"]); t0 = t0 or t
                delay = start + (t - t0) / a.speed - time.time()
                if delay > 0:
                    time.sleep(delay)
            if a.dry_run:
                if seq < 3:
                    print(json.dumps(msg))
            else:
                producer.send(a.topic, key=a.capture, value=msg)
            sent += 1
            if sent % 100000 == 0:
                print(f"[sensor] {sent} packets", file=sys.stderr, flush=True)
    if producer:
        producer.flush()
    print(f"[sensor] sent {sent} packets of '{a.capture}' to '{a.topic}'", file=sys.stderr)

if __name__ == "__main__":
    main()
