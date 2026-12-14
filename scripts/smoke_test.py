"""
Quick manual test: sends a handful of sample raw log lines into the
'raw-logs' topic, so you can confirm Parser -> OpenSearch (soc-events) and
Parser -> Enrichment -> OpenSearch (soc-enriched)
works end to end before wiring in the real BOTS data replay.
Fixed event_ids: running it twice still leaves exactly 3 documents.

Run from the host (not inside Docker), with: pip install kafka-python
  python3 scripts/smoke_test.py   (from the repo root)

Or inside a replay container (same Python 3.11 + Kafka client as the real replay; use this
if the host's Python/kafka-python is too new and times out on metadata):
  docker cp scripts/smoke_test.py sim-firewall:/tmp/smoke_test.py
  docker compose exec -e KAFKA_BROKERS=redpanda:9092 sim-firewall python /tmp/smoke_test.py
(not 'docker compose run': it would start a second sim-firewall with the same fixed IP)
"""

import json
import os
import time
from kafka import KafkaProducer

producer = KafkaProducer(
    # NOTE: 19092, not 9092 -- this is the 'OUTSIDE' listener Redpanda
    # advertises specifically for clients running on the host machine,
    # as opposed to other containers on the Docker network (which use
    # 'redpanda:9092' and port 9092 instead). See docker-compose.yml.
    # Override with KAFKA_BROKERS=redpanda:9092 when running inside a container (see below).
    bootstrap_servers=os.environ.get("KAFKA_BROKERS", "localhost:19092"),
    value_serializer=lambda v: json.dumps(v).encode("utf-8"),
    # kafka-python's automatic broker-version probing is a separate,
    # commonly-hit source of the same "Failed to update metadata" timeout
    # against newer brokers (Redpanda included). Pinning it explicitly
    # skips that probe.
    api_version=(2, 5, 0),
)

SAMPLE_EVENTS = [
    {
        "event_id": "smoke-1",
        "sourcetype": "linux_auth",
        "host": "LINUX-SRV",
        "source_ip": "10.0.0.12",
        "event_time": "2018-08-20T15:13:47.000Z",
        "raw": "Aug 20 15:13:47 ip-172-31-12-76 sshd[28883]: Disconnected from 121.18.238.115 port 58191 [preauth]",
    },
    {
        "event_id": "smoke-2",
        "sourcetype": "apache_access",
        "host": "WEB-SRV",
        "source_ip": "10.0.0.13",
        "event_time": "2018-08-20T15:17:39.000Z",
        "raw": '172.16.0.149 - - [20/Aug/2018:15:17:39 +0000] "GET / HTTP/1.1" 200 19591 "-" "ELB-HealthChecker/2.0"',
    },
    {
        "event_id": "smoke-3",
        "sourcetype": "cisco_asa",
        "host": "FROTHLY-FW1",
        "source_ip": "10.0.0.10",
        "event_time": "2018-08-20T15:18:00.000Z",
        "raw": 'Aug 20 15:18:00 FROTHLY-FW1 %ASA-4-106023: Deny tcp src inside:192.168.9.50/63348 dst outside:204.107.141.25/4282 by access-group "inside_access_in" [0x0, 0x0]',
    },
]

for event in SAMPLE_EVENTS:
    producer.send("raw-logs", event)
    print(f"sent: {event['raw'][:60]}...")
    time.sleep(0.5)

producer.flush()
print("done.")
