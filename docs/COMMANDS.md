# Commands

Run from `~/hyades-convergence` unless noted. The Splunk password lives in `.env`, not in commands.

## Stack

Go to the repo : cd ~/hyades-convergence

Start everything (rebuild images) : docker compose up -d --build

Reset everything (empties OpenSearch) : docker compose down -v

Rebuild from scratch after changing a config : docker compose down -v && docker compose up -d --build

Remove old leftover containers : docker compose up -d --remove-orphans

See what is running : docker compose ps

See all containers incl. stopped : docker ps -a

Watch CPU/memory per container : docker stats

Fluent Bit logs (last 30 lines) : docker compose logs fluent-bit --tail 30

Redpanda logs (last 30 lines) : docker compose logs redpanda --tail 30

## Splunk (temporary, only for extracting)

Start Splunk : docker compose --env-file .env -f tools/bots/docker-compose.splunk.yml up -d

Shut down Splunk (stops it, keeps the container, frees RAM) : docker stop splunk-bots

Start Splunk again after a stop : docker start splunk-bots

Remove the Splunk container completely : docker compose --env-file .env -f tools/bots/docker-compose.splunk.yml down

Check if Splunk is running : docker ps --filter name=splunk-bots

Test the Splunk login (replace PW) : curl -sk -u admin:'PW' 'https://localhost:8089/services/server/info?output_mode=json' | head -c 300

Show the password the container uses : docker exec splunk-bots printenv SPLUNK_PASSWORD

## Extract BOTS events (overwrites the output file)

Extract the attack window : python3 tools/bots/extract_bots.py --start 2018-08-20T09:45:00Z --end 2018-08-20T11:50:00Z --out data/events.ndjson

Extract a different hour : python3 tools/bots/extract_bots.py --start 2018-08-20T15:00:00Z --end 2018-08-20T16:00:00Z --out data/events.ndjson

Count extracted events : wc -l data/events.ndjson

First event of one source : grep '"role": "firewall"' data/events.ndjson | head -1 | cut -c1-140

Check the account-creation events are there : grep -c 'EventCode=4720' data/events.ndjson

Check the group-add events are there : grep -c 'EventCode=4732' data/events.ndjson

## Replay

Smoke test with 3 sample lines : python3 scripts/smoke_test.py

Replay all four sources : START=$(( $(date +%s) + 5 )); for h in firewall windows linux web; do docker compose exec -d sim-$h python /app/replay.py --role $h --start-at $START --speed 30; done

Replay one source and see errors (5 events) : docker compose exec sim-firewall python /app/replay.py --role firewall --limit 5 --speed 600 --source-ip 10.0.0.10

Replay a different file : docker compose exec -d sim-firewall python /app/replay.py --role firewall --file /data/OTHER.ndjson --start-at $START --speed 30

## Check OpenSearch

Total documents : curl -s 'localhost:9200/soc-events/_count'

Documents per source : curl -s 'localhost:9200/soc-events/_search?size=0&pretty' -H 'Content-Type: application/json' -d '{"aggs":{"s":{"terms":{"field":"sourcetype.keyword"}}}}'

Firewall lines that did not parse (want 0) : curl -s 'localhost:9200/soc-events/_count?q=sourcetype:cisco_asa%20AND%20NOT%20_exists_:msg_id'

Windows lines that did not parse (want 0) : curl -s 'localhost:9200/soc-events/_count?q=sourcetype:windows_security%20AND%20NOT%20_exists_:event_code'

Linux lines that did not parse (want 0) : curl -s 'localhost:9200/soc-events/_count?q=sourcetype:linux_auth%20AND%20NOT%20_exists_:process'

Look at one parsed document : curl -s 'localhost:9200/soc-events/_search?q=sourcetype:windows_security&size=1&pretty'

Show the raw text of unparsed Windows lines : curl -s 'localhost:9200/soc-events/_search?q=sourcetype:windows_security%20AND%20NOT%20_exists_:event_code&size=4&_source=raw,host&pretty'

## Tests

Run the parser tests : python3 -m unittest tests.test_parsers -v

## Network and memory

Inspect the virtual subnet : docker network inspect hyades-convergence_soc-net

Memory inside WSL : free -h

Free the WSL file cache : sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'

Restart WSL after editing .wslconfig (run in Windows) : wsl --shutdown

## Git

See what git would commit : git status

Check nothing secret is staged : git diff --cached --name-only
