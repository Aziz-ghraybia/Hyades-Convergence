# Changes

## DNS source and DomURLs (2026-12-14)
- New source `dns` (BOTS v3 `stream:dns`): extractor label with a reduction to one lookup per client,
  name and minute (218k -> 22k for the day), Fluent Bit route, enrichment mapper (`dns.question.name`,
  `dns.question.registered_domain`, type, response code, resolved IPs; IOC match on the queried name).
  Replayed by `sim-sensor` (`--role dns`).
- New detector `model:domurls` (`detection/domurls_job.py`, own image `Dockerfile.domurls`, Compose
  service `domurls`): frozen DomURLs_BERT + logistic-regression head trained on 8,992 labelled domains,
  threshold at 1% held-out false positives; known popular / advertising domains and internal names are
  not scored; scores cached per domain. Lists in `detection/domurls/`, rebuilt by
  `tools/models/domurls/build_lists.py`. `--baseline`: the same pipeline with a character n-gram model,
  for comparison (measured on BOTS: AUC 0.80, 4 of 333 domains flagged). Alerts are medium; high with an
  IOC match.
- Incidents: "Suspicious domains looked up: ..." title. Console: DomURLs in the detector filter, why each
  alert fired (score, threshold, names, answers), playbook for T1071 with D3FEND DNS Denylisting.
- RUNBOOK section 19, MODELS.md "DomURLs on DNS lookups". 152 tests.

## Console transparency (2026-12-14)
- Incident list and incident view scroll independently; the list keeps its position. Filters: text
  (title, IP, user, host, id), priority, ticket status, detector; "x of y incidents".
- Incidents store `priority.factors`: every point of the score with its reason (scores unchanged).
- Console: why this priority, ATT&CK techniques with names, tactics and links (from the synced ATT&CK
  data), D3FEND names, every alert with why it fired and its evidence samples, threat intel per
  indicator and provider.
- Template summaries: one concrete line per alert (time, detector, entity, signals / rules /
  indicators). Model prompt: what, who, when, how detected, techniques by name, confidence, unknowns;
  the model also receives technique names, the priority breakdown and threat-intel answers.

## Kitsune: saved model, outbox, duplicate packets (2026-12-14)
- `kitsune_job.py --save-model` keeps the trained model + threshold (`data/kitsune/kitsune_mirai.pkl`);
  `--model` reuses it (warm-up before flagging, then identical alerts); every run writes an outbox,
  `--resend` sends it again in seconds when something downstream lost it.
- Packets already seen (sensor run twice) are skipped with a warning instead of corrupting the run.

## Analyst console, Part 4 minimum (2026-12-14)
- `analyst/`: FastAPI service + one-page console (http://localhost:8000): incidents by priority ->
  ticket with a summary and a response playbook -> analyst status (new, in progress, closed, false
  positive) and notes. Tickets in the `tickets` index; regenerating keeps status and notes.
- Playbooks: `analyst/playbooks.json`, ATT&CK technique -> steps by NIST SP 800-61 phase with MITRE
  D3FEND ids (checked against d3fend.mitre.org), placeholders filled from the incident.
- One language-model call per ticket through LangChain (provider from `.env`: Groq, OpenAI, Google,
  Anthropic, or local Ollama). Output checked: unknown D3FEND ids dropped; an invented IP address or
  unreadable output -> template ticket. No model configured -> template ticket.
- Not yet: JWT login, Postgres, false-positive allowlist. 134 tests. RUNBOOK section 18.

## Network sensor: Kitsune as the gatekeeper (2026-12-14)
- `sim-sensor` (10.0.0.16) streams packet records to Kafka topic `packets` (`replay/replay_packets.py`).
- `detection/kitsune_job.py` + `kitsune_scorer.py`: Kitsune scores every packet live (trains on the first
  55,000, threshold from the next 45,000) and decides what goes on: normal packets stay at the sensor;
  anomalous packets (up to 500 per device and 30 minutes) and per-device summaries go to `raw-logs` as
  `network_packets` / `network_summary` and through Fluent Bit and enrichment like every log. Alerts per
  device and 30 minutes, evidence = enriched events. Kitsune core vendored unchanged (`detection/kitsune/`, MIT).
  Mirai capture: 764,137 packets -> 1,433 events forwarded (99.83% reduction), 2 alerts (the infected
  camera only), one incident, 566,130 events.
- Enrichment: mappers for `network_packets` and `network_summary`; Fluent Bit routes both.
- Alert schema: `make_alert(event_count=...)` when evidence is a sample. Incidents count events beyond
  the stored evidence (the web_admin UEBA incident now shows 637 events, not 100).
- Detection image: numpy, scipy, kafka-python; reads `enrichment/data/assets.csv`. 125 tests. RUNBOOK section 17.

## Kitsune and EMBER benchmarks reviewed (2026-12-14)
- Kitsune: the "near random" result came from wrong labels. Packets 70,000-100,000 of the Mirai
  capture, labelled attack, are normal traffic; the infection starts at packet 121,658. Re-run on the
  full capture (764,137 packets) with per-packet labels from the traffic: ROC AUC 0.990, 0.19% false
  alarms before the infection, first alert 137 packets after it. The SciPy fallback was not the cause.
- `tools/models/kitsune/`: standard-library pcap -> Kitsune TSV converter (matches tshark), runner for
  the authors' code (NumPy 2, no scapy / Cython needed for TSV input), evaluation, results JSON.
- EMBER: sound; report AUC 0.995 and the fixed 0.5 threshold, not the threshold tuned on the test sample.
- Write-up: `docs/MODELS.md`. 116 tests.

## UEBA on cloud identity data (2026-12-13)
- New sources: Azure AD sign-ins (`azure_signin`), Office 365 activity (`o365`), AWS CloudTrail
  (`aws_cloudtrail`), replayed by `sim-cloud` (10.0.0.15). JSON: Fluent Bit routes them without a parser,
  enrichment decodes them into ECS (user, source IP and country, device/user agent, action, outcome,
  access key, mail-rule parameters). The log collector is recorded as observer, not as a host.
- Firewall: AnyConnect VPN events carry `user.name`, `source.ip`, `event.action` (vpn-session-start ...).
- `detection/ueba.py`: identity analytics (impossible travel, new country, one IP several accounts,
  failures then success, key from several networks, error burst, new IP, new client), alerts per user
  and source IP. On BOTS: 7 of 8 attacker sources alerted, 2 of 53 others (development result).
- Incidents: "Account misuse" titles; an anomalous source that succeeded counts as compromise (+2).
- Ground truth and evaluation: `tools/eval/ueba_ground_truth.json`, `tools/eval/eval_ueba.py`.
- 114 tests. Pipeline update: RUNBOOK §16.

## DeepLog evaluated on BOTS; Windows process fields (2026-12-13)
- Enrichment: Windows Security events carry their process (`process.name/executable/pid`; for 4688 also
  parent and command line; 5156/5157 application and `network.direction`). **Re-enrich to get them on
  existing data** (RUNBOOK §15); new events get them automatically. No detector or incident changes.
- Attack labels: `label_attack_tree.py --c2 IP` also roots processes that talk to the C2 (finds the
  scheduled-task PowerShell). Process model with the new labels: precision 0.949, recall 0.848.
- DeepLog retrained on the BOTS laptops (3 designs) and **not deployed**: its detections are almost all
  "key never seen", it is noisier than a novelty rule, and it scores the Dropbox false positive above the
  attack. Write-up: `docs/MODELS.md`. Tools: `tools/models/` (dataset, training, comparison; PyTorch only
  for training).
- 95 tests.

## One alert format for every detector (2026-12-13)
- `detection/alert_schema.py`: `make_alert()` builds every alert, `validate()` checks it, `TEMPLATE` is the
  single `alerts` index mapping. Sigma rules, the process model and SigmaHQ all use it.
- Every alert now has `schema_version`, `detector`, `created`, `observables`, `scores`.
- One ID format: `ALR-` + 16 hex, from detector, rule, entity, start time and first event (stable on re-runs).
- `entity.user` = the account the activity is about; `entity.actor` = who did it (new; from the Windows
  Subject). svcvnc creation: user `svcvnc`, actor `FyodorMalteskesko`.
- Sysmon alerts show command lines as evidence samples instead of raw XML.
- `tests/test_alert_schema.py` runs all three detectors on real BOTS events and validates every alert (88 tests).
- **IDs changed: delete the `alerts` and `incidents` indexes once and re-run the detectors** (RUNBOOK §14).

## Quiet test run (2026-12-13)
- Tests close every file they open (no ResourceWarning) and no longer print the simulated
  connection tables; a clean run is dots and OK.

## Incident reporting (2026-12-13)
- `event_count` counts distinct events: an event seen by several detectors is counted once
  (FYODOR-L: 63 distinct events, was 77 summed).
- Titles name each detector once ("SigmaHQ: <top rule> (+N rules)"), instead of repeating every alert title.

## SigmaHQ signal from the rules pack (2026-12-13)
- `detection/sigma_inmem.py`: Sigma rules evaluated in Python on original field names (pySigma parse,
  Sigma semantics: case-insensitive, wildcards, windash, regex, fieldref, keywords). All 1,364 pack rules load.
- `detection/sigmahq/`: 1,296 curated SigmaHQ Windows process-creation rules (unchanged files, DRL 1.1),
  chosen by `tools/eval/select_sigmahq.py` without attack labels; `SELECTION.md` lists criteria and exclusions.
- `detection/sigmahq_job.py`: one alert per host and time window, with the matched rules, levels, ATT&CK.
- Enrichment keeps Sysmon `winlog.event_data` (stored, not indexed). **Re-enrich after updating** (RUNBOOK §13).
- Results on real BOTS Sysmon: SigmaHQ 0.73 precision / 0.34 recall; with the process model 0.95 recall.
  FYODOR-L incident now corroborated by three detectors (score 7). One known false incident (BGIST-L, Dropbox).
- Incident table: long technique lists no longer run into the title.
- 6 tests (`tests/test_sigmahq.py`); 79 in total.

## URLhaus moved (2026-12-13)
- abuse.ch retired `urlhaus.abuse.ch/downloads/text_online/` (HTTP 410). `sync_feeds.py` now uses the v2
  export `urlhaus-api.abuse.ch/v2/files/exports/<key>/recent.csv` (online URLs only), which needs
  `ABUSECH_AUTH_KEY` in the URL. The key is masked in all errors, snapshots and the manifest.

## Extraction without Splunk (2026-12-13)
- `tools/bots/journal_reader.py`: reads Splunk index files (`rawdata/journal.gz`) directly, streaming,
  standard library only. `tools/bots/extract_from_journal.py`: same output, markers and options as
  `extract_bots.py`, plus `--only` / `--merge` to add a source to an existing file.
- Checked against a real Splunk export: 31,889 / 31,889 events identical (raw text, sourcetype,
  timestamp to the millisecond). Full attack window in ~8 s, no Splunk, a few MB of RAM.
- Unit test with a synthetic journal (`tests/test_journal_reader.py`).

## Fix from the first real run (2026-12-13)
- **Enriched events on the web server were rejected by OpenSearch** (`can't merge a non object mapping
  [vulnerability.capec]`): synced CAPEC entries were objects, hand-written ones strings. Every CAPEC
  entry is now an object (`"source": "analyst"` for hand-written ones).
- The worker no longer drops rejected events silently: they go to `soc-enriched-errors` with the reason.
- New test: every field has one shape (object or value) across all CVEs and all fixture events.
- Smoke test can run inside `sim-firewall` (`KAFKA_BROKERS`), for hosts where Python 3.14's
  kafka-python times out on metadata.

## Connectivity tests (2026-12-13)
- `lookup.py --test`: one request per provider (8.8.8.8 / google.com); shows key set/missing, HTTP
  status, latency and the reason for a failure (key rejected, quota, no connection). Exit code 1 on failure.
- `sync_feeds.py --check`: every feed URL, 1 byte each (Range request). Same reporting.

## Sysmon source + process-behavior model on real data (2026-12-13)

### Added
- Fifth source `sysmon` (BOTS XmlWinEventLog Sysmon): extractor mapping and marker, `sim-endpoint`
  (10.0.0.14), Fluent Bit route and parser, enrichment mapper to ECS, 7 real BOTS fixtures.
- Encoded PowerShell decoding in enrichment, with IPs / URLs / domains extracted, IOC-matched and
  passed to the reputation lookup as alert `observables`.
- `detection/process_model.py`: process-behavior signal (13 weighted indicators with ATT&CK),
  alerts per host in the engine's alert schema, so the incident stage corroborates it with the rules.
- `tools/eval/`: extract Sysmon straight from the BOTS index files, label attack processes by process
  tree, evaluate the model. `docs/MODELS.md`: benchmark review + real-data results.
- 9 tests (`tests/test_process_model.py`).

### Changed
- Extractor `--max-bytes` 8 KB -> 64 KB (the attack's stager events are 10-18 KB and were dropped).
- Incident priority: + kill-chain breadth (3 tactics +1, 4+ +2). The FYODOR-L compromise goes from
  medium to critical. **Team decision: revert in `incidents.py` if not wanted.**

### Results
Process behavior on real BOTS Sysmon (attack window, 64 attack of 1,764 process events):
benchmark rules 0.30 precision / 0.17 recall; ported model 0.95 / 0.88 (indicators chosen knowing
the attack). Held-out hours: 0.11% false-positive rate, the one attack event caught.

## Intel providers: CrowdSec and OTX added, GreyNoise keyless (2026-12-13)
- GreyNoise's free key needs a work email. It stays as a keyless, best-effort provider.
- Added CrowdSec CTI (same role as GreyNoise: behaviours, scanner vs targeted, ATT&CK per IP)
  and AlienVault OTX (IPs and domains; pulses can only make an indicator suspicious).
- `INTEL_PROVIDERS` chooses which providers run. 3 new tests.

## Hybrid threat intel (2026-12-13)

### Added
- `intel/sync_feeds.py` (tier 1): MITRE ATT&CK + CAPEC, CVE Program records, CISA KEV, FIRST EPSS,
  CTID KEV -> ATT&CK mappings, abuse.ch Feodo + URLhaus, Spamhaus DROP -> `enrichment/data/feeds/`.
  Per-source snapshots, a manifest, failed sources keep their last snapshot, atomic writes.
- `intel/lookup.py` + `providers.py` (tier 2): Shodan InternetDB, AbuseIPDB, GreyNoise Community,
  VirusTotal for alert entities only. Privacy guard (public IPs/domains only), `intel-cache`,
  `intel-audit`, quotas from the audit log, `INTEL_MODE` off/cache/live, fail-open, `--check`, `--dry-run`.
- `intel` job in compose; keys and mode in `.env.example`; `docs/INTEL.md`.
- 25 tests (`tests/test_intel.py`), no network needed.

### Changed
- Enrichment loads the synced feeds next to the hand-written files: CIDR blocklists (bisect lookup),
  domain IOCs by exact host or parent domain (no scan of the list), synced CWE/CVSS/KEV/EPSS,
  CTID ATT&CK when available, otherwise the analyst's choice, labelled. Works unchanged without feeds.
- Incidents: +1 priority for a malicious reputation; `reputation` block on every incident.
  Reputation never escalates on its own.
- Alerts template maps `intel`.

### Shipped snapshot
`enrichment/data/feeds/` holds a first sync (2026-12-13) of ATT&CK, CAPEC, KEV, CTID and the four
CVE records. EPSS and the three blocklists could not be reached from where it was built: run
`sync_feeds.py` once on your machine to fill them.

### Found by the first sync
- Heartbleed is CWE-125 (was CWE-119 by hand); Struts is CWE-755 (was CWE-20).
- CWE -> CAPEC -> ATT&CK gives nothing usable for these CVEs; CTID's expert mapping is used instead.

## Merge: Part 1 + enrichment, detection and incidents (2026-12-13)

Started from the latest working copy (enrichment, detection, incidents added on top of Part 1)
and fixed what was found when running it on real data.

### Brought in
- `enrichment/`: Kafka `parsed-logs` → ECS + IOC / asset / CVE / technique-hint context → `soc-enriched`.
- `detection/engine.py` + `detection/rules/`: Sigma correlation pass 1 → `alerts`.
- `detection/incidents.py`: rule-based pass 2 + incident aggregator → `incidents`.
- Fluent Bit second output to Kafka `parsed-logs`; `enrichment` service and `detection` job in compose.

### Fixed
- **Wrong extraction window.** The previous `data/events.ndjson` covered 13:45–15:18 UTC (4 hours
  late) and contained no 4720/4732, so the Windows rules could never fire. Confirmed in the raw
  BOTS data that `svcvnc` is created at 10:08:17 UTC. The extractor now defaults to 09:45–11:50 UTC
  and prints / warns on the attack markers. **Re-extract before replaying.**
- **Duplicate events from backfill.** The worker and `backfill.py` used different document ids.
  The replay now stamps a stable `event_id` (identical BOTS lines stay distinct), used as `_id` in
  `soc-events` (Fluent Bit `Id_Key`) and `soc-enriched` (worker and backfill).
- **Circular IOCs.** 14 "auto-observed" IPs copied from this dataset's SSH failures made the IOC
  rule re-detect the brute force and inflate incidents as "corroborated". Removed; `ioc.csv` ships
  with a header only and explains what may go in it.
- **Self-corroboration in incidents.** Two rules now count as corroboration only if each brings
  events the others do not cover (`independent_rules`). Incidents carry `corroborated` and `rules`.
- **Firewall criticality floor.** For firewall events the firewall is now `asset.observer` and does
  not set `max_criticality` or attach its CVEs. Fixes the failing enrichment test.
- **Windows user names.** `FYODOR-L\svcvnc` (4732) and `svcvnc` (4720) now both give
  `user.name = svcvnc` (domain in `user.domain`), so the same account joins across events.

### Cleaned
- Removed a committed-looking `.env` (it held the Splunk password), leftover zips,
  `Zone.Identifier` files and `__pycache__`; restored `.env.example`.
- README, SETUP, COMMANDS, TROUBLESHOOTING and the design document describe what is built now.

### Tests
26 tests (was 20; one was failing): event-id stability with identical lines, event id carried
through enrichment, no self-observed IOCs shipped, user-name normalisation on the real 4732 shape,
same-evidence rules not counted as corroboration.

### Known, not changed
- Detection and incidents run as one-shot batch jobs, not streaming consumers.
- The real `svcvnc` incident scores 4 ("medium"); priority tuning is a decision for the team.
- `assets.csv` has no internal IPs yet, so firewall events carry no asset criticality.
