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
docker compose ps        # redpanda, opensearch, fluent-bit, topic-init, 4 sim-* containers
curl localhost:9200      # OpenSearch answers
```
Reset everything (empties OpenSearch): `docker compose down -v`

## 3. Smoke test (3 sample lines, no Splunk needed)
```
pip install kafka-python
python3 scripts/smoke_test.py
curl 'localhost:9200/soc-events/_count'      # 3
```

## 4. Get the BOTS v3 data (once per machine)
BOTS v3 is a Splunk app, not raw files. Put the app folder where `BOTS_APP_DIR` points
(for example `~/datasets/botsv3_data_set`), then start the temporary Splunk:
```
docker compose --env-file .env -f tools/bots/docker-compose.splunk.yml up -d
```
Wait a few minutes for it to start.

## 5. Extract raw events
```
python3 tools/bots/extract_bots.py --start 2018-08-20T09:45:00Z --end 2018-08-20T11:50:00Z --out data/events.ndjson
```
The password comes from `.env`. It prints a count per source and a WARNING if a source hit
`--cap` (the end of the window would be cut). This overwrites `data/events.ndjson`.
Then free the RAM: `docker stop splunk-bots`

## 6. Replay
```
docker compose down -v && docker compose up -d --build
START=$(( $(date +%s) + 5 ))
for h in firewall windows linux web; do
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

## Tests
```
python3 -m unittest tests.test_parsers -v
```
