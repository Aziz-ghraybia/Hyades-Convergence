# First full run: step by step

Follow the steps in order. Each step says **what to type**, **what you should see**, and **what
to do if you don't**. Don't skip ahead: every step checks the one before it.

Conventions:
- Lines in grey boxes are commands. Type them in the WSL (Ubuntu) terminal, one block at a time.
- "Repo root" means the `hyades-convergence` folder. Almost every command runs from there.
- If a step fails, stop and keep the output. Section 12 says what to send.

Time needed: about 1.5 hours the first time (most of it waiting for downloads and Splunk).

---

## 0. Check your machine (5 min)

Open the Ubuntu (WSL) terminal and run each line:

```bash
docker --version
docker compose version
python3 --version
free -h
df -h ~
```

You should see:
- a Docker version (any recent one) and `Docker Compose version v2.x`
- Python 3.10 or newer
- `free -h`: at least **8 GB total**. Splunk needs ~4 GB while extracting, the pipeline ~3 GB.
- `df -h ~`: at least **15 GB free** (Splunk image + BOTS data + Docker images)

If `docker` is not found: start Docker Desktop on Windows, and in Docker Desktop → Settings →
Resources → WSL Integration, switch on your Ubuntu distribution. Close and reopen the terminal.

If memory is under 8 GB, see `docs/COMMANDS.md` ("Network and memory") to raise the WSL limit
in `C:\Users\<you>\.wslconfig`, then run `wsl --shutdown` in Windows PowerShell and reopen Ubuntu.

---

## 1. Put the code and the data in place (10 min)

### 1.1 Unzip the repo into your WSL home folder (not under /mnt/c)

If the zip is in your Windows Downloads folder (replace `<you>` with your Windows user name):

```bash
cd ~
cp /mnt/c/Users/<you>/Downloads/hyades-convergence.zip ~
unzip hyades-convergence.zip
cd ~/hyades-convergence
ls
```

You should see: `README.md  CHANGES.md  docker-compose.yml  detection  docs  enrichment  fluent-bit  intel  replay  scripts  tests  tools  data ...`

If you already had an old `~/hyades-convergence`, rename it first: `mv ~/hyades-convergence ~/hyades-convergence-old`.

### 1.2 Put the BOTS v3 dataset outside the repo

The dataset is the big `botsv3_data_set` folder (it was inside your friend's `sahar.zip`, under
`allfather/`). It must be the **inner** folder, the one that directly contains `default/`,
`lookups/` and `var/`.

```bash
mkdir -p ~/datasets
# example if sahar.zip is in Windows Downloads:
cp /mnt/c/Users/<you>/Downloads/sahar.zip ~/datasets/
cd ~/datasets && unzip -q sahar.zip
ls ~/datasets/allfather/botsv3_data_set
```

You should see: `default  lookups  var` (and maybe `bin`, `metadata`, `README`).
Note that full path. You need it in the next step. Then go back:

```bash
cd ~/hyades-convergence
```

### 1.3 Create your `.env`

```bash
cp .env.example .env
nano .env
```

In `nano`, set these two lines (use your own password, at least 8 characters, letters + digits):

```
SPLUNK_PASSWORD=ChangeMe123
BOTS_APP_DIR=/home/<your-wsl-user>/datasets/allfather/botsv3_data_set
```

Leave everything else as it is for now (`INTEL_MODE=cache`, keys empty).
Save: `Ctrl+O`, `Enter`. Exit: `Ctrl+X`.

Check:
```bash
grep -E "SPLUNK_PASSWORD|BOTS_APP_DIR|INTEL_MODE" .env
ls "$(grep BOTS_APP_DIR .env | cut -d= -f2)"
```
You should see your three values, then `default lookups var`.
If `ls` says "No such file or directory", the path in `BOTS_APP_DIR` is wrong.

---

## 2. Unit tests on your machine (5 min, no Docker)

This checks all the logic (parsers, enrichment, rules, models, intel, incidents) before
anything runs in containers.

```bash
cd ~/hyades-convergence
python3 -m venv .venv
source .venv/bin/activate
pip install -r detection/requirements.txt kafka-python
python3 -m unittest discover -s tests
```

You should see, at the end:
```
Ran 70 tests in 0.0xs

OK
```

**Remember:** every time you open a new terminal, run `cd ~/hyades-convergence && source .venv/bin/activate`
before using `python3`. Your prompt then starts with `(.venv)`.

If `python3 -m venv` fails with "ensurepip is not available": `sudo apt install python3-venv`, then retry.
If a test fails: stop here and send the output (section 12).

---

## 3. Build and start the pipeline (10-15 min the first time)

```bash
docker compose up -d --build
```

The first time it downloads images (Redpanda, OpenSearch, Fluent Bit, Python). Wait until the
command returns. Then:

```bash
docker compose ps
```

You should see these with status **running** (or **healthy**):
`redpanda`, `opensearch`, `fluent-bit`, `enrichment`, `sim-firewall`, `sim-windows`,
`sim-linux`, `sim-web`, `sim-endpoint`.
`topic-init` is allowed to be missing or `exited (0)`: it ran once and finished.

Check each piece:

```bash
curl -s localhost:9200/_cluster/health?pretty | grep status
docker exec redpanda rpk topic list
docker compose logs fluent-bit --tail 15
docker compose logs enrichment --tail 15
```

You should see:
- `"status" : "green"` or `"yellow"` (yellow is normal with one node)
- topics `raw-logs` and `parsed-logs`
- Fluent Bit: no lines containing `[error]`
- Enrichment: a line saying it is consuming / waiting (no Python traceback)

If OpenSearch is not answering yet, wait 30 seconds and retry: it is slow to start.
If a container is `restarting`: `docker compose logs <name> --tail 50` and send that (section 12).

---

## 4. Smoke test: 3 sample lines through the whole pipeline (2 min)

```bash
python3 scripts/smoke_test.py
sleep 10
curl -s localhost:9200/soc-events/_count; echo
curl -s localhost:9200/soc-enriched/_count; echo
```

You should see `sent: ...` three times, then `{"count":3,...}` twice.

**Prove nothing is duplicated:** run it a second time.
```bash
python3 scripts/smoke_test.py
sleep 10
curl -s localhost:9200/soc-events/_count; echo
curl -s localhost:9200/soc-enriched/_count; echo
```
Still `3` and `3`. (If you see 6: tell me, the document-id fix is not working in Fluent Bit.)

Look at one enriched document:
```bash
curl -s 'localhost:9200/soc-enriched/_search?q=event.dataset:cisco_asa&pretty' | head -60
```
You should see ECS fields: `source.ip`, `destination.ip`, `event.action: deny`, and an `asset`
block with `observer` (the firewall).

If the counts stay 0: `docker compose logs fluent-bit --tail 50` and `docker compose logs enrichment --tail 50`.

If `smoke_test.py` fails with `KafkaTimeoutError: Failed to update metadata` (seen with Python 3.14 on
the host), run it inside a replay container instead. It is the same Kafka client the real replay uses:
```bash
docker cp scripts/smoke_test.py sim-firewall:/tmp/smoke_test.py
docker compose exec -e KAFKA_BROKERS=redpanda:9092 sim-firewall python /tmp/smoke_test.py
```

---

## 5. Extract the BOTS events

Two ways. Both write the same `data/events.ndjson`. **5A needs no Splunk and almost no RAM: use it
if your machine has less than ~5 GB free.** 5B is the original way with the temporary Splunk.

### 5A. Without Splunk (1 min, a few MB of RAM)

Reads the BOTS index files directly (`BOTS_APP_DIR` from `.env`). It gives exactly what Splunk gives:
checked on 31,889 events, identical text, sourcetype and timestamp.

```bash
python3 tools/bots/extract_from_journal.py --out data/events.ndjson
```
You should see:
```
4 bucket(s) overlap the window
cisco_asa          32015 events
windows_security   19119 events
linux_auth            83 events
apache_access        732 events
sysmon              6765 events
  marker 4720 account created (svcvnc): 1
  marker 4732 member added to local group (svcvnc -> Administrators): 2
  marker Sysmon process: net.exe user /add svcvnc: 2
wrote 58714 events to data/events.ndjson
```
**Already have a 4-source `data/events.ndjson` from Splunk?** Add only Sysmon to it (keeps everything else):
```bash
python3 tools/bots/extract_from_journal.py --only sysmon --merge data/events.ndjson --out data/events.ndjson
```
Then go to step 6.

### 5B. With the temporary Splunk (20-30 min, ~4 GB RAM)

#### 5.1 Start Splunk
```bash
docker compose --env-file .env -f tools/bots/docker-compose.splunk.yml up -d
```
Splunk takes **3 to 6 minutes** to start. Check every minute:
```bash
docker ps --filter name=splunk-bots
```
Wait until the STATUS column says `(healthy)`.

#### 5.2 Check the login
```bash
curl -sk -u admin:"$(grep SPLUNK_PASSWORD .env | cut -d= -f2)" \
  'https://localhost:8089/services/server/info?output_mode=json' | head -c 200; echo
```
You should see JSON starting with `{"links":...`.
If you see `Unauthorized`: the password in `.env` does not match the one Splunk was first started
with. Fix: `docker compose --env-file .env -f tools/bots/docker-compose.splunk.yml down -v`, then 5.1 again.

#### 5.3 Extract (writes `data/events.ndjson`)
```bash
python3 tools/bots/extract_bots.py --out data/events.ndjson
```
It takes a few minutes. You should see one count per source, then the markers:
```
cisco_asa          ... events
windows_security   ... events
linux_auth         ... events
apache_access      ... events
sysmon             ~6700 events
  marker 4720 account created (svcvnc): 1
  marker 4732 member added to local group (svcvnc -> Administrators): 2
  marker Sysmon process: net.exe user /add svcvnc: 2
wrote ... events to data/events.ndjson
```
**Write the five counts down**, you need them in step 6.

- All three markers must be above 0. If one is 0: stop, do not replay; send me the output.
- If you see `WARNING: ... reached --cap`: run it again with `--cap 300000`.

#### 5.4 Stop Splunk (frees ~4 GB of RAM)
```bash
docker stop splunk-bots
```

---

## 6. Replay the attack into the pipeline (10 min)

### 6.1 Start from empty indexes
```bash
docker compose down -v
docker compose up -d --build
sleep 60
curl -s localhost:9200/_cluster/health?pretty | grep status
```
(`down -v` deletes the smoke-test documents too: that's intended.)

### 6.2 Start all five replays at the same moment
```bash
START=$(( $(date +%s) + 5 ))
for h in firewall windows linux web endpoint; do
  docker compose exec -d sim-$h python /app/replay.py --role $h --start-at $START --speed 30
done
```
`--speed 30` replays the 2 h 05 min window in about **4-5 minutes**.

### 6.3 Watch it fill up
Run this every minute until the numbers stop growing:
```bash
curl -s 'localhost:9200/soc-events/_search?size=0&pretty' -H 'Content-Type: application/json' \
  -d '{"aggs":{"s":{"terms":{"field":"sourcetype.keyword"}}}}' | grep -E '"key"|doc_count"'
curl -s localhost:9200/soc-enriched/_count; echo
```
You should end with each source's count **equal to what the extractor printed** in step 5,
and `soc-enriched` equal to the total of `soc-events` (the enrichment worker may lag by a minute).

### 6.4 Every line parsed? (each must say `"count":0`)
```bash
curl -s 'localhost:9200/soc-events/_count?q=sourcetype:cisco_asa%20AND%20NOT%20_exists_:msg_id'; echo
curl -s 'localhost:9200/soc-events/_count?q=sourcetype:windows_security%20AND%20NOT%20_exists_:event_code'; echo
curl -s 'localhost:9200/soc-events/_count?q=sourcetype:linux_auth%20AND%20NOT%20_exists_:process'; echo
curl -s 'localhost:9200/soc-events/_count?q=sourcetype:sysmon%20AND%20NOT%20_exists_:event_code'; echo
```
(Apache has no check here; it is small.) If one is not 0, send me 3 examples:
`curl -s 'localhost:9200/soc-events/_search?q=sourcetype:sysmon%20AND%20NOT%20_exists_:event_code&size=3&_source=raw&pretty'`

### 6.5 Is the attack in the enriched data?
```bash
curl -s 'localhost:9200/soc-enriched/_search?q=user.name:svcvnc%20OR%20process.command_line:svcvnc&size=10&_source=@timestamp,event.dataset,event.code,process.command_line,group.name&pretty' | head -90
```
You should see Windows events 4720/4732 **and** Sysmon process events with `net user /add svcvnc`.

```bash
curl -s 'localhost:9200/soc-enriched/_search?q=_exists_:process.command_line_decoded&size=1&_source=host.name,threat.extracted&pretty'
```
You should see `threat.extracted` with `https://45.77.53.176:443` and `45.77.53.176`: the attacker's
C2 server, decoded from the PowerShell stager.

---

## 7. Detection: Sigma rules (3 min)

First a dry run (writes nothing):
```bash
docker compose run --rm detection python engine.py --dry-run
```
You should see a table of rules with `matched events` and `alerts`. Expect at least:
- `win_account_created` → 1 alert
- `win_group_member_added` → 1 or 2 alerts

Then for real:
```bash
docker compose run --rm detection python engine.py
curl -s 'localhost:9200/alerts/_search?size=0&pretty' -H 'Content-Type: application/json' \
  -d '{"aggs":{"r":{"terms":{"field":"rule.name"}}}}' | grep -E '"key"|doc_count"'
```

---

## 8. Detection: process-behavior model on Sysmon (2 min)

```bash
docker compose run --rm detection python process_model.py --dry-run
```
You should see about **1,764 process events**, about **59 flagged**, and alerts like:
```
  high    FYODOR-L.froth.ly      53 events  T1036.005,T1053.005,T1059.001,T1098,T1136.001,...
  high    BSTOLL-L.froth.ly       1 events  T1059.001,T1204.002
  high    ABUNGST-L.froth.ly      2 events  T1059.001,T1204.002
  medium  BGIST-L.froth.ly        2 events  T1204.002          <- known false positive (Dropbox installer)
```
Then for real:
```bash
docker compose run --rm detection python process_model.py
```

---

## 9. Threat intel (10 min; works without any API key)

### 9.1 Can the feed sources be reached?
```bash
docker compose run --rm intel python sync_feeds.py --check
```
Every row should say `OK`. A row with `needs a key (ABUSECH_AUTH_KEY?)` means abuse.ch wants its
free key: you can continue without it.

### 9.2 Download the feeds, load them, re-enrich
```bash
docker compose run --rm intel python sync_feeds.py
docker compose restart enrichment
docker compose run --rm enrichment python backfill.py
python3 -c "import json; [print(f'{k:10} {v[\"status\"]}') for k, v in json.load(open('enrichment/data/feeds/manifest.json')).items()]"
```
You should see `ok` for most sources. Failed ones keep their previous snapshot; the rest still work.

### 9.3 Test the online services
```bash
docker compose run --rm intel python lookup.py --test
```
Without keys: `shodan_internetdb` and `greynoise` say `OK`, the others `skipped (no key)`. That's fine.

**Optional, when you have keys:** put them in `.env` (`VT_API_KEY=...`, `ABUSEIPDB_API_KEY=...`,
`OTX_API_KEY=...`), run `lookup.py --test` again: each one with a key must say `OK`.
`FAIL: key rejected` = wrong key. `NO CONNECTION` = network/proxy.

### 9.4 Reputation for the alerts
See first what would be sent (only public IPs/domains; nothing internal):
```bash
docker compose run --rm intel python lookup.py --dry-run
```
You should see `45.77.53.176` in the list (the C2), plus any public attacker IPs.

Then for real, in live mode, one time:
```bash
docker compose run --rm -e INTEL_MODE=live intel python lookup.py
curl -s 'localhost:9200/intel-audit/_search?size=20&_source=provider,indicator,status&pretty' | grep -E 'provider|indicator|status'
```
The audit list shows exactly what left your machine, and to whom.

---

## 10. Incidents (2 min): the end result

```bash
docker compose run --rm detection python incidents.py --dry-run
```
You should see, at the top:
```
INC-...  critical  ...  Suspicious process behavior (...) + Windows local account created + ... - FYODOR-L.froth.ly
```
That is the whole attack on FYODOR-L in **one** incident: the Sysmon model and two Windows rules
corroborate each other, across 4+ ATT&CK tactics. The single stager launches on BSTOLL-L and
ABUNGST-L appear as separate, lower-priority incidents.

Then for real, and look at it:
```bash
docker compose run --rm detection python incidents.py
curl -s 'localhost:9200/incidents/_search?size=10&sort=priority.score:desc&_source=title,priority,technique,corroborated,rules,reputation.verdict&pretty'
```

---

## 11. Repeat-safety check (3 min)

Run the three jobs again and compare the counts. They must not change (every id is deterministic):
```bash
curl -s localhost:9200/alerts/_count; echo; curl -s localhost:9200/incidents/_count; echo
docker compose run --rm detection python engine.py
docker compose run --rm detection python process_model.py
docker compose run --rm detection python incidents.py
curl -s localhost:9200/alerts/_count; echo; curl -s localhost:9200/incidents/_count; echo
```
Same numbers before and after. Then you are done: **the full pipeline works end to end.**

To stop everything (keeps the data): `docker compose stop`
To delete everything and start over: `docker compose down -v`

---

## 12. If something fails: what to send

Copy into the chat:
1. The step number and the exact command you ran.
2. Its full output.
3. The last logs of the container involved, e.g.:
```bash
docker compose ps
docker compose logs fluent-bit --tail 50
docker compose logs enrichment --tail 50
```

### Quick fixes for the usual problems

| Symptom | Fix |
|---|---|
| `permission denied ... docker.sock` | `sudo usermod -aG docker $USER`, close and reopen the terminal |
| `port is already allocated` (9200, 9092, 8000, 8089) | Something else uses it: `docker ps -a`, stop the old container, or `docker compose down` in the old repo folder |
| OpenSearch exits with code 137 | Out of memory: stop Splunk (`docker stop splunk-bots`), raise WSL memory (step 0) |
| `max virtual memory areas vm.max_map_count` in OpenSearch logs | `sudo sysctl -w vm.max_map_count=262144` |
| `KafkaTimeoutError` from `smoke_test.py` | The stack isn't up yet, or another program uses port 19092. Wait 30 s; check `docker compose ps` |
| Counts stay 0 after the replay | `ls -la data/events.ndjson` (must be several MB), then run one replay in the foreground: `docker compose exec sim-endpoint python /app/replay.py --role endpoint --limit 5 --speed 600` |
| A marker is 0 in step 5.3 | Window or timezone wrong: run the extractor with no `--start/--end` (the defaults are right) |
| `soc-enriched` stays far below `soc-events` | `docker compose logs enrichment --tail 50` and send it |
| `ModuleNotFoundError` when running `python3 ...` on the host | You forgot `source .venv/bin/activate` |
| More detail on known issues | `docs/TROUBLESHOOTING.md` |

---

## 13. Adding SigmaHQ to an existing setup (after the first run)

What changes: enrichment now keeps the original Sysmon field names, and a third detector runs the
curated SigmaHQ rules (`detection/sigmahq/`). From the repo root:

```bash
python3 -m unittest discover -s tests                       # Ran 79 tests ... OK
docker compose build enrichment detection
docker compose up -d enrichment
curl -s -X DELETE localhost:9200/soc-enriched; echo          # new mapping for the raw Sysmon fields
docker compose run --rm enrichment python backfill.py        # re-enrich from soc-events (~1 min)
docker compose run --rm detection python sigmahq_job.py --dry-run
```
You should see `1296 SigmaHQ rule(s) loaded`, about **1,764 process events**, and alerts like:
```
  high     BSTOLL-L.froth.ly         1 events  ... HackTool - Empire PowerShell Launch Parameters
  critical FYODOR-L.froth.ly        16 events  ... HackTool - Empire PowerShell UAC Bypass, ...
  medium   BGIST-L.froth.ly          6 events  ... Regsvr32 Execution From Potential Suspicious Location
```
Then write it and rebuild the incidents (re-run the other detectors too: deleting `soc-enriched` does
not touch `alerts`, but the full chain keeps everything consistent):
```bash
docker compose run --rm detection python engine.py
docker compose run --rm detection python process_model.py
docker compose run --rm detection python sigmahq_job.py
docker compose run --rm intel python lookup.py
curl -s -X DELETE localhost:9200/incidents; echo
docker compose run --rm detection python incidents.py
```
Expect 6 incidents: FYODOR-L **critical** with rules `process_behavior, sigmahq, win_account_created,
win_group_member_added`; the SSH brute force, BSTOLL-L x2 and ABUNGST-L medium; and BGIST-L medium,
which is the known false positive (Dropbox installer, see `docs/MODELS.md`).

## 14. After the shared alert format update (5 min)

Alert IDs changed format, so old alerts would sit next to new ones. Clear them once, then re-run.

```bash
cd ~/hyades-convergence/hyades-convergence
python3 -m unittest discover -s tests                 # expect: Ran 88 tests ... OK
docker compose build detection
curl -s -X DELETE localhost:9200/alerts; echo
curl -s -X DELETE localhost:9200/incidents; echo
docker compose run --rm detection python engine.py
docker compose run --rm detection python process_model.py
docker compose run --rm detection python sigmahq_job.py
docker compose run --rm intel python lookup.py
docker compose run --rm detection python incidents.py
```

Check that every alert has the new fields (the three counts must be equal):

```bash
curl -s localhost:9200/alerts/_count
curl -s "localhost:9200/alerts/_count?q=schema_version:1"
curl -s "localhost:9200/alerts/_search?size=0" -H 'Content-Type: application/json' \
  -d '{"aggs":{"d":{"terms":{"field":"detector"}}}}' | python3 -m json.tool | grep -A2 '"key"'
```

Expected: the same 17 alerts and 6 incidents as before (FYODOR-L critical, 64 events), and the account
alerts now show `"actor": "FyodorMalteskesko"` next to `"user": "svcvnc"`:

```bash
curl -s "localhost:9200/alerts/_search?q=rule.name:win_account_created&_source=entity" | python3 -m json.tool
```

## 15. Windows process fields (after the DeepLog update, 3 min)

Windows Security events now carry their process name, id, parent and command line. New events get them
automatically; to add them to the data you already replayed, re-enrich once. Nothing in alerts or
incidents changes, so the detectors do not need to run again.

```bash
cd ~/hyades-convergence/hyades-convergence
python3 -m unittest discover -s tests                 # expect: Ran 95 tests ... OK
docker compose build enrichment
docker compose up -d enrichment
docker compose run --rm enrichment python backfill.py   # same ids: overwrites, no duplicates
```

Check: the attacker's `net.exe` launch should now show its process and the PowerShell that started it.

```bash
curl -s "localhost:9200/soc-enriched/_search?size=1&q=event.code:4688+AND+process.name:net.exe&_source=process" \
  | python3 -m json.tool | grep -E '"name"|command_line'
```

DeepLog itself is not part of the pipeline: it was evaluated and turned down (`docs/MODELS.md`).
Reproducing the evaluation needs PyTorch and the full-day extract; steps are in `docs/MODELS.md`.

## 16. UEBA: cloud identity sources and the account-misuse detector (15 min)

Three new sources go through the pipeline: Azure AD sign-ins, Office 365 activity and AWS CloudTrail,
replayed by a new machine, `sim-cloud` (10.0.0.15). They cover the whole day (09:00-16:00), because
UEBA needs normal activity around the attack, and the leaked AWS key was used at 09:16. VPN logins from
the firewall now carry user and IP too.

### 16.1 Tests and the new events
```bash
cd ~/hyades-convergence/hyades-convergence
python3 -m unittest discover -s tests                 # expect: Ran 114 tests ... OK
cp data/events.ndjson data/events.backup.ndjson       # keep a copy, just in case
python3 tools/bots/extract_from_journal.py --start 2018-08-20T09:00:00Z --end 2018-08-20T16:00:00Z \
    --only azure_signin o365 aws_cloudtrail --merge data/events.ndjson --out data/events.ndjson
```
Expect `azure_signin 220`, `o365 1071`, `aws_cloudtrail 6571`, `merged: kept ... events of other
sources`, and two markers above 0 (Hong Kong sign-ins 27, leaked key 10). Your other sources are kept
as they were.

### 16.2 Rebuild what changed, replay only the cloud machine
```bash
docker compose up -d --build fluent-bit enrichment sim-cloud
docker compose build detection
docker compose exec -d sim-cloud python /app/replay.py --role cloud --speed 60
```
About 6-7 minutes. Watch until the three counts stop growing (220 / 1071 / 6571):
```bash
curl -s 'localhost:9200/soc-events/_search?size=0&pretty' -H 'Content-Type: application/json' \
  -d '{"aggs":{"s":{"terms":{"field":"sourcetype.keyword","size":20}}}}' | grep -E '"key"|doc_count"'
```

### 16.3 Re-enrich once (VPN user and IP on the firewall events already stored)
```bash
docker compose run --rm enrichment python backfill.py   # same ids: overwrites, no duplicates
curl -s 'localhost:9200/soc-enriched/_count?q=event.action:vpn-session-start'; echo   # a few, not 0
```

### 16.4 Run UEBA
```bash
docker compose run --rm detection python ueba.py --dry-run
```
Expect about **6,650 identity events** and **14 alerts**, among them:
```
  high     09:16:14 web_admin      139.198.18.205    637 events  key_many_ips, ...   <- leaked AWS key
  critical 09:51:09 bgist          104.207.83.63      57 events  impossible_travel, new_country, ...
  critical 10:40:46 fyodor         104.207.83.63      23 events  ..., ip_shared_new_user, ...
  critical 11:15:13 fyodor         199.66.91.253      46 events  failures_then_success, ...
  medium   11:42:37 klagerfield    199.66.91.253      11 events  failures_then_success
  critical 09:52:33 jacobsmythe    13.210.217.221      1 events  ...   <- known false positive (service account)
```
Then for real, intel, and the incidents rebuilt:
```bash
docker compose run --rm detection python ueba.py
docker compose run --rm intel python lookup.py
curl -s -X DELETE localhost:9200/incidents; echo
docker compose run --rm detection python incidents.py
```
Expect **15 incidents**: your 6 endpoint ones unchanged, plus 9 identity ones. The top ones read
`Account misuse: bgist, fyodor (impossible travel, ...) (account used successfully) - 104.207.83.63`
and `Account misuse: fyodor, klagerfield (failures then success, ...) - 199.66.91.253`: one attacker
IP, two stolen accounts each.

Optional, with your API keys: `docker compose run --rm -e INTEL_MODE=live intel python lookup.py` now
also checks the attacker IPs from the sign-ins (public IPs only, as always).

## 17. Network sensor: Kitsune as the gatekeeper (about 35 min, mostly waiting)

A second scenario next to BOTS: an IoT network where a camera gets infected with Mirai. The sensor
(`sim-sensor`, 10.0.0.16) streams every packet record into Kafka topic `packets`. Kitsune (a neural
network that learns the network's normal traffic as it goes) scores each packet and decides what goes on:
normal packets stay at the sensor, anomalous ones (and one summary per device every 30 minutes) go into
`raw-logs` and through the whole pipeline: Fluent Bit -> enrichment -> `soc-enriched` -> alerts ->
intel -> incidents. Uses about 250 MB of RAM while it runs.

### 17.1 The capture (skip if you did the Kitsune steps of item 4)
```bash
cd ~/hyades-convergence/hyades-convergence
git clone --depth 1 https://github.com/ymirsky/Kitsune-py third_party/Kitsune-py
mkdir -p data/kitsune
python3 -c "import zipfile; zipfile.ZipFile('third_party/Kitsune-py/mirai.zip').extract('mirai.pcap', 'data/kitsune')"
python3 tools/models/kitsune/pcap_to_tsv.py data/kitsune/mirai.pcap data/kitsune/mirai.tsv   # 764137 packets
```

### 17.2 Tests, topic, images
```bash
python3 -m unittest discover -s tests                         # expect: Ran 125 tests ... OK
docker compose exec redpanda rpk topic create packets         # "TOPIC_ALREADY_EXISTS" is fine too
docker compose up -d --build fluent-bit enrichment sim-sensor
docker compose build detection
```

### 17.3 The sensor sends the packets (1-3 min)
```bash
docker compose exec sim-sensor python /app/replay_packets.py --file /data/kitsune/mirai.tsv --capture mirai
docker compose exec redpanda rpk topic describe packets -p    # HIGH-WATERMARK 764137
```
Send the capture **once**. If the high watermark is higher (1528274 = sent twice), the job skips the
repeated packets and prints a `WARNING`, but clean the topic anyway:
```bash
docker compose exec redpanda rpk topic delete packets
docker compose exec redpanda rpk topic create packets
docker compose exec sim-sensor python /app/replay_packets.py --file /data/kitsune/mirai.tsv --capture mirai
```
If a run already wrote wrong results (alerts for many devices at 05:46 and 06:16), remove them before
running 17.4 again:
```bash
curl -s -X POST 'localhost:9200/alerts/_delete_by_query?q=detector:%22model:kitsune%22'; echo
for i in soc-enriched soc-events; do
  curl -s -X POST "localhost:9200/$i/_delete_by_query" -H 'Content-Type: application/json' \
    -d '{"query":{"terms":{"sourcetype.keyword":["network_packets","network_summary"]}}}' >/dev/null
done
curl -s -X POST 'localhost:9200/soc-enriched/_delete_by_query?q=event.dataset:network_packets%20OR%20event.dataset:network_summary'; echo
```

### 17.4 Kitsune scores them and opens the gate (25-35 min)
```bash
docker compose run --rm detection python kitsune_job.py --save-model
```
It prints progress every 50,000 packets (`train` until 55,000, then `detect`), then:
```
  high    2018-10-25T06:54:04 Anomalous network behaviour from 192.168.2.110: 99% of its packets (arp-request 180966, tcp/23 2999, icmp 898)
  high    2018-10-25T07:16:23 Anomalous network behaviour from 192.168.2.110: 100% of its packets (arp-request 370338, tcp/23 6124, icmp 1710)
model saved: /app/state/kitsune_mirai.pkl
764137 packets scored in ...s; thresholds {'mirai': 0.3976...}
gate: 762803 packets stayed at the sensor, 1334 anomalous packets and 99 device summaries forwarded (99.83% reduction)
2 alert(s) -> 'alerts'; forwarded events -> 'raw-logs' -> soc-enriched; outbox /app/state/kitsune_outbox.jsonl
```
(Times are the capture's: 25 October 2018.) Two files land in `data/kitsune/`:
- `kitsune_mirai.pkl`, the trained model and its threshold.
- `kitsune_outbox.jsonl`, everything this run forwarded and alerted.

**Never wait 30 minutes again for the same result:**
- Something downstream lost the events (Fluent Bit or enrichment not rebuilt, OpenSearch wiped):
  `docker compose run --rm detection python kitsune_job.py --resend` sends the outbox again, in seconds.
- New packets, same network: `... kitsune_job.py --model` uses the saved model instead of training. It
  still scores every packet (that is most of the time); it watches the first 100,000 without flagging,
  so its traffic statistics fill up first, and on this capture it gives exactly the same alerts.

### 17.5 The forwarded events went through the whole pipeline
```bash
curl -s 'localhost:9200/soc-enriched/_count?q=event.dataset:network_packets'; echo    # 1334
curl -s 'localhost:9200/soc-enriched/_count?q=event.dataset:network_summary'; echo    # 99
curl -s 'localhost:9200/soc-enriched/_search?size=1&q=event.dataset:network_summary%20AND%20source.ip:192.168.2.110&_source=network,kitsune,event.start,event.end&pretty'
```
The summary shows the camera's packets in a window, how many were anomalous and how many were forwarded.

### 17.6 Incidents
```bash
docker compose run --rm intel python lookup.py                # private IPs: nothing to look up, that's fine
curl -s -X DELETE localhost:9200/incidents; echo
docker compose run --rm detection python incidents.py
```
Expect **16 incidents**: your 15, plus `Anomalous network behaviour from 192.168.2.110 ...`, medium,
2 alerts, 566,130 events (06:54-07:45). Medium because one detector alone, with no corroboration and no
asset criticality for the IoT network, does not reach high: the same rule as for BSTOLL-L. To give the
camera a criticality, add a line to `enrichment/data/assets.csv` (e.g. `ipcam-02,192.168.2.110,iot-camera,4,facilities,`)
and run 17.4 again.

## 18. Analyst console: tickets with a summary and a response playbook (10 min)

Incidents become tickets: a summary and a response playbook (ATT&CK technique -> NIST SP 800-61
phases and MITRE D3FEND techniques, personalised with the incident's hosts, users and IPs), plus the
analyst's status and notes. One language-model call per ticket through LangChain; without a model the
ticket is written from a template, so the console always works.

### 18.1 Optional: a language model
In `.env` (see `.env.example`), for example with Groq's free tier:
```
LLM_PROVIDER=groq
LLM_MODEL=llama-3.3-70b-versatile
GROQ_API_KEY=<your key>
```
Others: `openai` + `OPENAI_API_KEY`, `google_genai` + `GOOGLE_API_KEY`, `anthropic` + `ANTHROPIC_API_KEY`.
Model names change often: take a current one from your provider's model list (a small, fast model is
enough: the reasoning is already done, the model only writes). If the name is wrong, the ticket's
"Checks" line shows the provider's error and the template is used. The model only receives the incident JSON (alerts,
entities, counts, up to 3 evidence samples per alert), never whole logs.

### 18.2 Start it
```bash
python3 -m unittest discover -s tests                         # Ran 139 tests ... OK (some may be skipped)
docker compose up -d --build analyst
curl -s localhost:8000/api/health; echo                         # shows the model, or null for templates
```
Open **http://localhost:8000** in your Windows browser (WSL forwards the port).

### 18.3 Use it
Each incident shows, top to bottom: why it got its priority (every point of the score), its ATT&CK
techniques by ID, name and tactic (linked to attack.mitre.org), the ticket, every alert with why it
fired and its evidence samples, and what the threat-intel providers said about its public IPs and
domains (run `INTEL_MODE=live` lookups first, 18.4).

1. Pick an incident on the left (ordered by priority).
2. **Write ticket**: summary, response playbook with NIST phases and D3FEND ids, open questions.
   "Written by llm:groq/..." means the model's text passed the checks; "Written by template" with a
   "Checks" line means the model's answer was rejected (an invented IP address, unreadable output, a
   network error) and the template was used instead.
3. Set the status (new, in progress, closed, false positive), add a note, **Save**. Regenerating a
   ticket keeps its status and notes.

Tickets are stored in the `tickets` index:
```bash
curl -s 'localhost:9200/tickets/_search?size=5&_source=ticket_id,status,report.generated_by&pretty'
```
### 18.4 Threat intel in the console
```bash
docker compose run --rm -e INTEL_MODE=live intel python lookup.py     # the ~11 public attacker IPs, free quotas
docker compose run --rm detection python incidents.py                 # malicious verdicts raise the priority
```
Reload the console: the Threat intel section lists each provider's answer. BOTS v3 dates from 2018, so
today's reputation of those addresses may be clean or unknown: that says nothing about 2018.

Not in this version (stated as future work): login (JWT), Postgres for tickets, and turning "false
positive" verdicts into an allowlist for the detectors.

## 19. DNS and DomURLs: does a looked-up domain look malicious? (about 25 min, mostly waiting)

A new source, DNS lookups (BOTS v3 `stream:dns`, replayed by the network sensor), and a new detector,
DomURLs: the DomURLs_BERT encoder turns each looked-up domain into a vector and a small head trained on
labelled domains scores it (details and why the encoder is frozen: `docs/MODELS.md`, DomURLs).
Domains of the organisation (`froth.ly`), internal names and the ~84k known popular and advertising
domains are not scored.

### 19.1 Tests
```bash
cd ~/hyades-convergence/hyades-convergence
pip install tldextract scikit-learn            # in your .venv; without them 1 test is skipped / the job tests skip
python3 -m unittest discover -s tests          # expect: Ran 152 tests ... OK
```

### 19.2 Add DNS to the events file (whole day, like the cloud sources)
```bash
cp data/events.ndjson data/events.backup.ndjson
python3 tools/bots/extract_from_journal.py --start 2018-08-20T09:00:00Z --end 2018-08-20T16:00:00Z \
    --only dns --merge data/events.ndjson --out data/events.ndjson
```
Expect `dns: kept about 22,400 of about 218,400 events after reduction` (one lookup per client, name and
minute; Stream's statistics rows dropped), `merged: kept ... events of other sources`, and the marker
`DNS lookups of coinhive.com` above 0.

### 19.3 Rebuild, replay DNS only, check
```bash
docker compose up -d --build fluent-bit enrichment
grep -c 'parsed.dns' fluent-bit/fluent-bit.conf                      # 1 (if 0: wrong folder, see 17)
docker compose exec -d sim-sensor python /app/replay.py --role dns --speed 60    # about 7 minutes
sleep 480
curl -s 'localhost:9200/soc-enriched/_count?q=event.dataset:dns'; echo                                # about 22,400
curl -s 'localhost:9200/soc-enriched/_count?q=dns.question.registered_domain:coinhive.com'; echo      # above 0
curl -s 'localhost:9200/soc-enriched-errors/_count'; echo            # 0, or index_not_found: both fine
```

### 19.4 Train the head (once)
```bash
docker compose build domurls                                          # torch CPU + transformers: a few minutes
docker compose run --rm domurls python domurls_job.py --train
```
The first run downloads DomURLs_BERT (about 440 MB) into `./data/hf`, embeds the 8,992 labelled domains
(a few minutes on a CPU) and prints the held-out AUC, precision / recall / false positive rate at a few
thresholds, and the chosen threshold (the lowest that keeps false positives at or below 1% of benign
held-out domains). The head is saved to `./data/domurls/domurls_head.json`. If the run is killed (exit
code 137, out of memory), add `-e DOMURLS_BATCH=8`.

### 19.5 Score the DNS lookups
```bash
docker compose run --rm domurls python domurls_job.py --dry-run --top 30   # look first, writes nothing
docker compose run --rm domurls python domurls_job.py                     # alerts -> 'alerts'
docker compose build detection && docker compose run --rm detection python incidents.py
docker compose run --rm -e INTEL_MODE=live intel python lookup.py         # domains in alerts get looked up too
docker compose run --rm detection python incidents.py
docker compose up -d --build analyst
```
What to look for: the unknown domains 172.16.197.137 looked up around 15:13-15:17 (`dereksing.top`,
`kw34h-lithi-owo.tk`, `platinum-casino.ru`) and `acrobatverify.com` (15:05). `coinhive.com` (13:38,
browser cryptomining) is a well-formed name: a name-only model may score it low, which is what the IOC
feeds and the threat-intel lookup are for. None of these domains is in the training or known lists.
In the console, the detector filter has **DomURLs (DNS)**; each alert shows its score, the threshold, the
names looked up and what they resolved to. Alerts are medium (the name alone is a lead); an IOC match on
the domain makes them high.

For the report, the same pipeline with a character n-gram model instead of BERT (seconds, no download,
never writes alerts):
```bash
docker compose run --rm domurls python domurls_job.py --train --baseline
docker compose run --rm domurls python domurls_job.py --baseline --top 30
```
Expected (measured on the BOTS v3 day): AUC 0.80, threshold 0.9993, 4 domains above it, 5 alerts
(`kw34h-lithi-owo.tk`, `acrobatverify.com`, `ageverify.co`, `secureserver.net`). Paste the BERT and the
baseline outputs: the comparison goes in the report.
