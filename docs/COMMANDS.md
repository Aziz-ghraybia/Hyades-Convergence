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

Extract the attack window (UTC, also the default) : python3 tools/bots/extract_bots.py --start 2018-08-20T09:45:00Z --end 2018-08-20T11:50:00Z --out data/events.ndjson

Extract a different hour (UTC, keep the Z) : python3 tools/bots/extract_bots.py --start 2018-08-20T15:00:00Z --end 2018-08-20T16:00:00Z --out data/other.ndjson

Count extracted events : wc -l data/events.ndjson

First event of one source : grep '"role": "firewall"' data/events.ndjson | head -1 | cut -c1-140

Check the account-creation events are there : grep -c 'EventCode=4720' data/events.ndjson

Check the group-add events are there : grep -c 'EventCode=4732' data/events.ndjson

Check the Sysmon attack events are there : grep -c 'user /add svcvnc' data/events.ndjson

Decoded PowerShell and what was found in it : curl -s 'localhost:9200/soc-enriched/_search?q=_exists_:process.command_line_decoded&size=3&_source=host.name,threat.extracted&pretty' 

## Replay

Smoke test with 3 sample lines : python3 scripts/smoke_test.py

Replay all five sources : START=$(( $(date +%s) + 5 )); for h in firewall windows linux web endpoint; do docker compose exec -d sim-$h python /app/replay.py --role $h --start-at $START --speed 30; done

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

## Enrichment

Enrichment logs : docker compose logs enrichment --tail 30

Enriched documents : curl -s 'localhost:9200/soc-enriched/_count'

Look at one enriched Windows event : curl -s 'localhost:9200/soc-enriched/_search?q=event.dataset:windows_security&size=1&pretty'

The svcvnc events : curl -s 'localhost:9200/soc-enriched/_search?q=user.name:svcvnc&_source=@timestamp,event.code,user,group,host&pretty'

Events that matched an IOC : curl -s 'localhost:9200/soc-enriched/_count?q=threat.ioc_match:true'

Apply edited assets/IOCs/CVEs to existing data : docker compose up -d --build enrichment && docker compose run --rm enrichment python backfill.py

## Detection and incidents

Dry run of the rules (writes nothing) : docker compose run --rm detection python engine.py --dry-run

Write alerts : docker compose run --rm detection python engine.py

Process-behavior model on Sysmon (dry run) : docker compose run --rm detection python process_model.py --dry-run

Process-behavior model, write alerts : docker compose run --rm detection python process_model.py

SigmaHQ rules on Sysmon (dry run) : docker compose run --rm detection python sigmahq_job.py --dry-run

SigmaHQ rules, write alerts : docker compose run --rm detection python sigmahq_job.py

Which SigmaHQ rules matched : curl -s 'localhost:9200/alerts/_search?q=detector:sigmahq&_source=entity.host,rule.level,matched_rules.title&pretty'

Write incidents : docker compose run --rm detection python incidents.py

Alerts per rule : curl -s 'localhost:9200/alerts/_search?size=0&pretty' -H 'Content-Type: application/json' -d '{"aggs":{"r":{"terms":{"field":"rule.name"}}}}'

Incidents, highest priority first : curl -s 'localhost:9200/incidents/_search?size=20&sort=priority.score:desc&_source=incident_id,title,priority,technique&pretty'

## Threat intel

Sync all public feeds : docker compose run --rm intel python sync_feeds.py

Sync one feed : docker compose run --rm intel python sync_feeds.py --only kev

Which feeds are fresh / failed : cat enrichment/data/feeds/manifest.json

Load synced feeds into the worker : docker compose restart enrichment

Connectivity test, all providers (key, HTTP status, reason) : docker compose run --rm intel python lookup.py --test

Connectivity test, all feed sources : docker compose run --rm intel python sync_feeds.py --check

Full lookup of one IP (changes nothing) : docker compose run --rm intel python lookup.py --check 8.8.8.8

What would be sent : docker compose run --rm intel python lookup.py --dry-run

Reputation for all alerts : docker compose run --rm intel python lookup.py

Everything ever sent out : curl -s 'localhost:9200/intel-audit/_search?size=50&sort=@timestamp:desc&_source=@timestamp,provider,indicator,status&pretty'

Alerts with a malicious reputation : curl -s 'localhost:9200/alerts/_search?q=intel.reputation.verdict:malicious&_source=rule.name,entity,intel.reputation&pretty'

## Tests

Run all tests : python3 -m unittest discover -s tests -v

Run the parser tests only : python3 -m unittest tests.test_parsers -v

## Network and memory

Inspect the virtual subnet : docker network inspect hyades-convergence_soc-net

Memory inside WSL : free -h

Free the WSL file cache : sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'

Restart WSL after editing .wslconfig (run in Windows) : wsl --shutdown

## Git

See what git would commit : git status

Check nothing secret is staged : git diff --cached --name-only
