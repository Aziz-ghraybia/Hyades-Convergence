"""Enrichment worker: Kafka 'parsed-logs' -> enrich -> OpenSearch 'soc-enriched'.
Offsets are committed only after OpenSearch accepted the batch (at-least-once).
The document _id is the event_id stamped by the replay, so a redelivery, a second replay
of the same file or a backfill all overwrite the same document instead of duplicating it.
Records without event_id (e.g. the smoke test) fall back to partition-offset."""
import asyncio, json, logging, os
from aiokafka import AIOKafkaConsumer
from opensearchpy import AsyncOpenSearch
from opensearchpy.helpers import async_bulk
from enrich import Context, enrich_record, doc_id

BROKERS = os.environ.get("KAFKA_BROKERS", "redpanda:9092")
TOPIC = os.environ.get("IN_TOPIC", "parsed-logs")
OS_URL = os.environ.get("OPENSEARCH_URL", "http://opensearch:9200")
INDEX = os.environ.get("OUT_INDEX", "soc-enriched")
ERRORS = INDEX + "-errors"          # events OpenSearch refused, with the reason (inspect, fix, backfill)
log = logging.getLogger("enrichment")

TEMPLATE = {
    "index_patterns": ["soc-enriched*"],
    "template": {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {"properties": {
            "@timestamp": {"type": "date"},
            "source": {"properties": {"ip": {"type": "ip"}, "port": {"type": "integer"}, "is_private": {"type": "boolean"},
                                      "geo": {"properties": {"location": {"type": "geo_point"}}}}},
            "destination": {"properties": {"ip": {"type": "ip"}, "port": {"type": "integer"}, "is_private": {"type": "boolean"}}},
            "observer": {"properties": {"ip": {"type": "ip"}}},
            "event": {"properties": {"id": {"type": "keyword"}, "code": {"type": "keyword"}, "action": {"type": "keyword"}, "dataset": {"type": "keyword"},
                                     "outcome": {"type": "keyword"}, "category": {"type": "keyword"},
                                     "original": {"type": "text", "index": False}}},
            "host": {"properties": {"name": {"type": "keyword"}}},
            "user": {"properties": {"name": {"type": "keyword"}, "email": {"type": "keyword"}}},
            "user_agent": {"properties": {"original": {"type": "keyword"}}},
            "threat": {"properties": {"ioc_match": {"type": "boolean"}}},
            "dns": {"properties": {"question": {"properties": {"name": {"type": "keyword"}, "type": {"type": "keyword"},
                                                               "registered_domain": {"type": "keyword"}}},
                                   "response_code": {"type": "keyword"}, "resolved_ip": {"type": "ip"}}},
            "asset": {"properties": {"max_criticality": {"type": "integer"}}},
            "parsed": {"type": "object", "dynamic": False},
            "winlog": {"properties": {"event_data": {"type": "object", "enabled": False}}},
        }}}}

async def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    ctx = Context()
    log.info("loaded %d host assets, %d IOCs", len(ctx.assets_by_host), len(ctx.ioc))
    es = AsyncOpenSearch(hosts=[OS_URL])
    await es.indices.put_index_template(name="soc-enriched", body=TEMPLATE)
    consumer = AIOKafkaConsumer(TOPIC, bootstrap_servers=BROKERS, group_id="enrichment",
                                enable_auto_commit=False, auto_offset_reset="earliest")
    for attempt in range(30):          # wait for Kafka / topic to exist
        try:
            await consumer.start(); break
        except Exception as e:
            log.warning("kafka not ready (%s), retry", e); await asyncio.sleep(2)
    log.info("consuming %s -> %s", TOPIC, INDEX)
    try:
        while True:
            batches = await consumer.getmany(timeout_ms=1000, max_records=500)
            actions, n_bad = [], 0
            for tp, msgs in batches.items():
                for m in msgs:
                    try:
                        rec = json.loads(m.value)
                        doc = enrich_record(rec, ctx)
                    except Exception:
                        n_bad += 1; log.exception("bad record at %s-%s", m.partition, m.offset); continue
                    actions.append({"_index": INDEX, "_id": doc_id(rec, f"{m.partition}-{m.offset}"), "_source": doc})
            if actions:
                ok, errs = await async_bulk(es, actions, raise_on_error=False, stats_only=False)
                if errs:
                    # never lose a rejected event silently: keep it, with the reason, in soc-enriched-errors
                    log.error("%d bulk errors, first: %s", len(errs), errs[0])
                    by_id = {a["_id"]: a["_source"] for a in actions}
                    dlq = []
                    for e in errs:
                        info = next(iter(e.values()))
                        src = by_id.get(info.get("_id"), {})
                        dlq.append({"_index": ERRORS, "_id": info.get("_id"), "_source": {
                            "@timestamp": src.get("@timestamp"), "event_id": info.get("_id"),
                            "dataset": src.get("event", {}).get("dataset"),
                            "error": json.dumps(info.get("error"))[:2000],
                            "raw": src.get("event", {}).get("original")}})
                    await async_bulk(es, dlq, raise_on_error=False)
                log.info("indexed %d docs (%d rejected -> %s, %d unreadable)", ok, len(errs), ERRORS, n_bad)
            if batches:
                await consumer.commit()
    finally:
        await consumer.stop(); await es.close()

if __name__ == "__main__":
    asyncio.run(main())
