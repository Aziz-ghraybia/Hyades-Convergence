# Hyades Convergence

A virtual AI SOC analyst: many raw SIEM alerts converge into a few prioritized,
evidence-backed incidents. Full design: `docs/AI_SOC_Analyst_Prep_Document.md`.

## Status

| Part | What | State |
|---|---|---|
| 1 | Kafka (Redpanda) + Fluent Bit + OpenSearch, virtual subnet, BOTS log replay | done |
| 2 | Sigma correlation, alert generator, AI models | next |
| 3 | Correlation on predictions, incident aggregator | |
| 4 | SLM summarizer, playbook, ticket, dashboard | |

Enrichment is deliberately not in this repo yet; it returns as its own commit.

## Layout

```
docker-compose.yml        the pipeline (Redpanda, OpenSearch, Fluent Bit, 4 simulated machines)
.env.example              copy to .env (git-ignored) for the Splunk password and BOTS path
fluent-bit/               parsers.conf + fluent-bit.conf (one parser per source type)
replay/                   image + script each simulated machine uses to replay its logs
tools/bots/               extract_bots.py + a temporary Splunk compose file (extraction only)
scripts/smoke_test.py     sends 3 sample lines to check the plumbing
tests/                    parser regex tests + real BOTS sample lines
docs/                     SETUP.md, COMMANDS.md, TROUBLESHOOTING.md, project document
data/                     extracted events (git-ignored)
```

The BOTS v3 dataset lives outside the repo (e.g. `~/datasets/botsv3_data_set`).

## Sources replayed

| Source label | BOTS sourcetype | Simulated machine | IP |
|---|---|---|---|
| `cisco_asa` | `cisco:asa` | `sim-firewall` | 10.0.0.10 |
| `windows_security` | `WinEventLog:Security` | `sim-windows` | 10.0.0.11 |
| `linux_auth` | `linux_secure` | `sim-linux` | 10.0.0.12 |
| `apache_access` | `access_combined` | `sim-web` | 10.0.0.13 |

The pipeline only sees these labels, never Splunk sourcetypes. Raw lines are not
touched before Kafka; Fluent Bit does the parsing.

## Why Fluent Bit, Python everywhere else

The backend is Python-only on purpose, to keep the integration surface small for
a small team. Fluent Bit is the one deliberate exception: a lightweight, config-driven
log processor with native Kafka input and OpenSearch output, so there is no code to maintain.

## Quick start

See `docs/SETUP.md` (step by step) and `docs/COMMANDS.md` (cheat sheet).
Run the parser tests with `python3 -m unittest tests.test_parsers -v`.

Keep the repo inside the WSL2 filesystem (`~/...`), not under `/mnt/c`.
