#!/usr/bin/env python3
"""Replay one role's events into Kafka, paced like a live log flow.

Runs inside a sim-* container. Each container replays only the events of
its own role, stamping its own IP as source_ip, so the topic receives
interleaved traffic from several "machines" on the virtual subnet.
All containers share --start-at (a unix time) so the merged timeline stays
in order.

  python replay.py --role firewall --file /data/events.ndjson \
      --start-at 1760000000 --speed 60
speed 60 = one minute of BOTS time per real second. --dry-run prints
instead of producing.
"""
import argparse, collections, hashlib, json, os, sys, time

def add_event_ids(events):
    """Stamp a stable event_id on each event (same file -> same ids on every replay).
    Identical lines (BOTS has thousands) are told apart by their occurrence number,
    so none of them collapse into one document."""
    out, seen = [], collections.Counter()
    for e in events:
        key = f'{e["sourcetype"]}|{e["host"]}|{e["t"]}|{e["raw"]}'
        seen[key] += 1
        e.setdefault("event_id", hashlib.sha1(f"{key}|{seen[key]}".encode()).hexdigest()[:24])
        out.append(e)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", required=True)
    ap.add_argument("--file", default="/data/events.ndjson")
    ap.add_argument("--brokers", default=os.environ.get("KAFKA_BROKERS", "redpanda:9092"))
    ap.add_argument("--topic", default="raw-logs")
    ap.add_argument("--source-ip", default=os.environ.get("SOURCE_IP", "0.0.0.0"))
    ap.add_argument("--speed", type=float, default=60.0, help="time compression factor")
    ap.add_argument("--start-at", type=float, default=0.0,
                    help="shared wall-clock start (unix); default = now")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    with open(a.file) as f:
        events = add_event_ids(json.loads(line) for line in f)
    if not events:
        sys.exit("no events in file")
    t0 = events[0]["t"]                       # timeline origin = first event of ALL roles
    mine = [e for e in events if e["role"] == a.role]
    if a.limit:
        mine = mine[:a.limit]
    start = a.start_at or time.time()

    producer = None
    if not a.dry_run:
        from kafka import KafkaProducer
        producer = KafkaProducer(bootstrap_servers=a.brokers,
                                 value_serializer=lambda v: json.dumps(v).encode(),
                                 linger_ms=20)
    sent = 0
    for e in mine:
        due = start + (e["t"] - t0) / a.speed
        delay = due - time.time()
        if delay > 0:
            time.sleep(delay)
        msg = {"event_id": e["event_id"], "sourcetype": e["sourcetype"], "host": e["host"],
               "source_ip": a.source_ip, "event_time": e["event_time"], "raw": e["raw"]}
        if a.dry_run:
            print(json.dumps(msg)[:200])
        else:
            producer.send(a.topic, msg)
        sent += 1
    if producer:
        producer.flush()
    print(f"[{a.role}] sent {sent} events", file=sys.stderr)

if __name__ == "__main__":
    main()
