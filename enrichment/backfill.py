"""Re-enrich documents that already sit in the old 'soc-events' index into 'soc-enriched'
(so you don't have to replay BOTS), using the exact same enrich_record().
Documents get the same _id as the live worker gives them (the replay's event_id), so running
both never duplicates events. Only events replayed before event_id existed fall back to 'bf-<id>'.
  docker compose run --rm enrichment python backfill.py
"""
import os
from opensearchpy import OpenSearch
from opensearchpy.helpers import scan, bulk
from enrich import Context, enrich_record, doc_id
from worker import TEMPLATE

es = OpenSearch(hosts=[os.environ.get("OPENSEARCH_URL", "http://opensearch:9200")])
es.indices.put_index_template(name="soc-enriched", body=TEMPLATE)
ctx = Context()
def gen():
    for h in scan(es, index="soc-events", query={"query": {"match_all": {}}}):
        yield {"_index": "soc-enriched", "_id": doc_id(h["_source"], "bf-" + h["_id"]),
               "_source": enrich_record(h["_source"], ctx)}
ok, errs = bulk(es, gen(), raise_on_error=False, chunk_size=1000)
print("indexed", ok, "errors", len(errs))
