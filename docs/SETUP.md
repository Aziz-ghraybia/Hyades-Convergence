# Setup and run guide

Everything runs inside WSL2 with the repo in the WSL filesystem, e.g. `~/hyades-convergence`
(not under `/mnt/c`). Needs Docker with the Compose plugin and Python 3. All commands run
from the repo root unless noted.

## 1. Configure
```
cd ~/hyades-convergence
cp .env.example .env
```
Edit `.env`: set `SPLUNK_PASSWORD` (8+ characters) and `BOTS_APP_DIR` (absolute path to the
INNER `botsv3_data_set` folder, the one that contains `default/ lookups/ var/`).
`.env` is git-ignored; never commit it.

## 2. Start the pipeline
```
docker compose up -d --build
docker compose ps        # redpanda, opensearch, fluent-bit, enrichment, topic-init, 5 sim-* containers
curl localhost:9200      # OpenSearch answers
```
Reset everything (empties OpenSearch): `docker compose down -v`

## 3. Smoke test (3 sample lines, no Splunk needed)
```
python3 -m venv .venv && source .venv/bin/activate     # once; plain pip is blocked on recent Ubuntu
pip install kafka-python
python3 scripts/smoke_test.py
curl 'localhost:9200/soc-events/_count'      # 3 (still 3 if you run it twice)
curl 'localhost:9200/soc-enriched/_count'    # 3
```

## 4. Get the BOTS v3 data (once per machine)
BOTS v3 is a Splunk app, not raw files. Put the app folder where `BOTS_APP_DIR` points
(for example `~/datasets/botsv3_data_set`), then start the temporary Splunk:
```
docker compose --env-file .env -f tools/bots/docker-compose.splunk.yml up -d
```
Wait a few minutes for it to start.

## 5. Extract raw events
No RAM for Splunk? `python3 tools/bots/extract_from_journal.py --out data/events.ndjson` reads the
BOTS index files directly and gives the same file (see `docs/RUNBOOK.md`, step 5A). Otherwise:
```
python3 tools/bots/extract_bots.py --start 2018-08-20T09:45:00Z --end 2018-08-20T11:50:00Z --out data/events.ndjson
```
These are also the defaults. Times are **UTC** (keep the trailing `Z`). Times you read in the
Splunk web UI are shown in your own timezone, so convert them before passing them here.

The password comes from `.env`. It prints a count per source, a WARNING if a source hit
`--cap` (the end of the window would be cut), and the attack markers:
```
  marker 4720 account created (svcvnc): 1
  marker 4732 member added to local group (svcvnc -> Administrators): 2
  marker Sysmon process: net.exe user /add svcvnc: 2
```
If a marker is 0 the window is wrong; do not replay that file. This overwrites `data/events.ndjson`.
Then free the RAM: `docker stop splunk-bots`

## 6. Replay
The `enrichment` service starts with the stack and enriches every event as it arrives.
```
docker compose down -v && docker compose up -d --build
START=$(( $(date +%s) + 5 ))
for h in firewall windows linux web endpoint; do
  docker compose exec -d sim-$h python /app/replay.py --role $h --start-at $START --speed 30
done
```
The two-hour window replays in about 4 to 5 minutes. Use `--file /data/<name>.ndjson` to
replay a different export.

## 7. Verify
```
curl -s 'localhost:9200/soc-events/_count'
curl -s 'localhost:9200/soc-events/_search?size=0&pretty' -H 'Content-Type: application/json' -d '{"aggs":{"s":{"terms":{"field":"sourcetype.keyword"}}}}'
curl -s 'localhost:9200/soc-events/_count?q=sourcetype:cisco_asa%20AND%20NOT%20_exists_:msg_id'
curl -s 'localhost:9200/soc-events/_count?q=sourcetype:windows_security%20AND%20NOT%20_exists_:event_code'
curl -s 'localhost:9200/soc-events/_count?q=sourcetype:linux_auth%20AND%20NOT%20_exists_:process'
```
The last three should be 0 (lines that did not parse). Problems: see `docs/TROUBLESHOOTING.md`.

Enriched index (same count as `soc-events` once the worker has caught up):
```
curl -s 'localhost:9200/soc-enriched/_count'
curl -s 'localhost:9200/soc-enriched/_count?q=event.code:4720'          # >= 1
docker compose logs enrichment --tail 20
```

## 8. Detection and incidents (one-shot jobs, run after the replay)
```
docker compose run --rm detection python engine.py --dry-run   # rules, matched events, alerts; writes nothing
docker compose run --rm detection python engine.py             # writes the 'alerts' index
docker compose run --rm detection python process_model.py      # Sysmon process behavior -> 'alerts' 
docker compose run --rm detection python incidents.py          # writes the 'incidents' index
```
Both are idempotent (deterministic ids): running them again overwrites, never duplicates.

## 9. Threat intel (optional, see docs/INTEL.md)
Public feeds into local files (no key needed), then restart the worker:
```
docker compose run --rm intel python sync_feeds.py
docker compose restart enrichment
```
Online reputation for alerts: put your keys and `INTEL_MODE=live` in `.env`, then between the
two detection steps:
```
docker compose run --rm intel python lookup.py --test            # keys and network OK?
docker compose run --rm detection python engine.py
docker compose run --rm detection python process_model.py
docker compose run --rm intel python lookup.py
docker compose run --rm detection python incidents.py
```
Set `INTEL_MODE=cache` again before a demo: same answers, nothing sent.

## Re-enrich without replaying
After editing `enrichment/data/*` (assets, IOCs, CVEs), rebuild and backfill from `soc-events`:
```
docker compose up -d --build enrichment
docker compose run --rm enrichment python backfill.py
```
Documents keep the same ids as the live worker gave them, so this overwrites in place.

## Tests
```
pip install -r detection/requirements.txt   # once (pySigma, PyYAML, opensearch-py)
# the intel tests need nothing else: providers are tested with fake HTTP answers
python3 -m unittest discover -s tests -v
```
