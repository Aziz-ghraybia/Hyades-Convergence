# Hyades Convergence

A virtual AI SOC analyst: many raw SIEM alerts converge into a few prioritized,
evidence-backed incidents. Full design: `docs/AI_SOC_Analyst_Prep_Document.md`.

## Status

| Part | What | State |
|---|---|---|
| 1 | Kafka (Redpanda) + Fluent Bit + OpenSearch, virtual subnet, BOTS log replay, enrichment, hybrid threat intel | done |
| 2a | Sigma correlation (pass 1) + alert generator | done (batch job) |
| 2b | AI models / detection signals | in the pipeline: process model + SigmaHQ (Sysmon), UEBA (cloud/VPN sign-ins), Kitsune (network packets, AUC 0.99); DeepLog evaluated on BOTS and turned down (`docs/MODELS.md`) |
| 3 | Pass 2 + incident aggregator | done: rules and the process model corroborate each other per host; kill-chain breadth in priority |
| 4 | SLM summarizer, playbook, ticket, dashboard | |

What changed in the last merge: `CHANGES.md`.

## Layout

```
docker-compose.yml        the pipeline (Redpanda, OpenSearch, Fluent Bit, enrichment, 4 simulated machines,
                          detection job)
.env.example              copy to .env (git-ignored) for the Splunk password and BOTS path
fluent-bit/               parsers.conf + fluent-bit.conf (one parser per source type)
enrichment/               worker (Kafka parsed-logs -> soc-enriched), enrich.py (pure logic), backfill.py,
                          data/ (assets, IOCs, CVE context, technique hints; feeds/ = synced public data)
intel/                    hybrid threat intel: sync_feeds.py (tier 1, public feeds -> local files),
                          lookup.py (tier 2, online reputation for alert entities, cached + audited)
detection/                engine.py (Sigma pass 1 -> alerts), process_model.py (Sysmon process behavior -> alerts),
                          sigmahq_job.py + sigma_inmem.py + sigmahq/ (curated SigmaHQ rules -> alerts),
                          incidents.py (pass 2 -> incidents), rules/*.yml
replay/                   image + script each simulated machine uses to replay its logs
tools/bots/               extract_bots.py + a temporary Splunk compose file (extraction only);
                          extract_from_journal.py reads the BOTS index files directly, no Splunk needed
tools/eval/               evaluate models on real BOTS data straight from the index files (no Splunk)
scripts/smoke_test.py     sends 3 sample lines to check the plumbing
tests/                    parser, enrichment, detection, incident tests + real BOTS sample lines
docs/                     SETUP.md, COMMANDS.md, TROUBLESHOOTING.md, project document
data/                     extracted events (git-ignored)
```

The BOTS v3 dataset lives outside the repo (e.g. `~/datasets/botsv3_data_set`).

## Data flow

```
sim-* replay ──> Kafka raw-logs ──> Fluent Bit (parse) ──┬──> OpenSearch soc-events     (parsed only)
                                                         └──> Kafka parsed-logs ──> enrichment ──> OpenSearch soc-enriched
soc-enriched ──> detection/engine.py (Sigma)    ──> OpenSearch alerts
soc-enriched ──> detection/process_model.py     ──> OpenSearch alerts   (Sysmon process behavior)
soc-enriched ──> detection/sigmahq_job.py       ──> OpenSearch alerts   (1,296 curated SigmaHQ rules on Sysmon)
soc-enriched ──> detection/ueba.py              ──> OpenSearch alerts   (identity: Azure AD, O365, CloudTrail, VPN, SSH)
sim-sensor   ──> Kafka packets ──> detection/kitsune_job.py ──┬──> alerts            (Kitsune: device verdicts)
                                  (normal packets stay here)   └──> Kafka raw-logs     (anomalous packets + summaries -> Fluent Bit -> enrichment)
alerts       ──> intel/lookup.py (reputation)   ──> alerts.intel        (public IPs/domains only)
alerts       ──> detection/incidents.py (rules) ──> OpenSearch incidents
incidents    ──> analyst/ (FastAPI, LangChain)  ──> OpenSearch tickets   (summary + NIST/D3FEND playbook; console on :8000)

public feeds ──> intel/sync_feeds.py (on demand / daily) ──> enrichment/data/feeds/ ──> enrichment
```
Threat intel is hybrid: bulk public data is downloaded into local files (every event is enriched
offline), and only alert entities get live lookups. Details: `docs/INTEL.md`.

All three detectors write one shared alert format (`detection/alert_schema.py`), so incidents,
threat intel and later stages treat their alerts the same way. Fields: `docs/ALERT_SCHEMA.md`.

Every event carries an `event_id` stamped by the replay. It is the document `_id` in both
`soc-events` and `soc-enriched`, so replaying the same file again, a Kafka redelivery, or a
backfill all overwrite instead of duplicating.

## Sources replayed

| Source label | BOTS sourcetype | Simulated machine | IP |
|---|---|---|---|
| `cisco_asa` | `cisco:asa` | `sim-firewall` | 10.0.0.10 |
| `windows_security` | `WinEventLog:Security` | `sim-windows` | 10.0.0.11 |
| `linux_auth` | `linux_secure` | `sim-linux` | 10.0.0.12 |
| `apache_access` | `access_combined` | `sim-web` | 10.0.0.13 |
| `sysmon` | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | `sim-endpoint` | 10.0.0.14 |

The pipeline only sees these labels, never Splunk sourcetypes. Raw lines are not
touched before Kafka; Fluent Bit does the parsing.

The attack window is **2018-08-20 09:45–11:50 UTC**. The `svcvnc` backdoor account is created
on FYODOR-L at 10:08:17 UTC (events 4720, then 4732 into Users and Administrators); Sysmon shows
the whole chain around it (Edge -> Empire PowerShell stager -> UAC bypass -> svcvnc -> scheduled
task -> scanner -> firewall off -> Struts exploit). The extractor checks the markers and warns if
they are missing.

## Why Fluent Bit, Python everywhere else

The backend is Python-only on purpose, to keep the integration surface small for
a small team. Fluent Bit is the one deliberate exception: a lightweight, config-driven
log processor with native Kafka input and OpenSearch output, so there is no code to maintain.

## Quick start

First time? Follow `docs/RUNBOOK.md`: every step from an empty machine to the final incident,
with what you should see at each step. Then `docs/SETUP.md` (reference) and `docs/COMMANDS.md` (cheat sheet).
Run all tests with `python3 -m unittest discover -s tests -v`
(detection tests need `pip install -r detection/requirements.txt`).

Keep the repo inside the WSL2 filesystem (`~/...`), not under `/mnt/c`.
