# AI SOC Analyst — Hyades Convergence — Project Capstone Document

**Project name:** Hyades Convergence
**Author:** Mohamed Aziz Ghraybia
**Objective:** Virtual AI-powered SOC analyst — log collection, correlation, automated investigation, summarization, ticket creation, and recommendations. Goal: reduce thousands of raw SIEM alerts to a handful of prioritized, evidence-backed incidents.
**Academic context:** Originally scoped as an internship-prep idea, this document is now the project for the **Project (build-your-own-solution)** subject only. **Machine Learning is a fully separate, standalone project** — its own dataset, its own notebook (EDA → preprocessing → training → evaluation), on its own timeline, with no dependency on this build. The compressed AWS/DevSecOps version explored separately is also set aside, since the AWS-tied subject was cancelled — this original, self-hosted architecture is the one being built. Timeline is being finalized separately and is intentionally not locked to a fixed day count in this document.

---

## Executive Summary

This project is a pipeline, not one model. Raw logs are ingested, normalized, and enriched with context; deterministic rules generate candidate alerts; several small, specialized models score those alerts on different signal types; a second rules layer correlates the model scores into escalated incidents; those incidents are grouped and tagged with MITRE ATT&CK techniques; a small language model turns the structured result into a readable summary and a guided response playbook; and everything lands as a ticket on a dashboard.

The guiding principle throughout: **deterministic logic decides what's true, small models score narrow signals, and a language model only explains — never detects.** This keeps the system explainable, auditable, and runnable entirely on modest local hardware, with no paid cloud service and no data leaving the network. Every design choice in this document — the two-pass correlation, the switch from a large security LLM to a small general-purpose one, the decision to generate response guidance instead of automated remediation — follows from that same principle.

---

## 1. Core Idea

Don't build one giant model that does everything. Build a pipeline where:
- **Deterministic logic** (rules, lookups) does the parts that don't need learning.
- **Small, specialized DL/ML models** each score one narrow signal type.
- **One small language model (SLM)**, used only at the end, turns structured findings into human-readable summaries, recommendations, and response guidance.

This keeps the system explainable (every verdict traces back to evidence), auditable, and runnable on modest hardware — no GPU cluster required.

---

## 2. Possible Solutions

Before settling on the architecture in this document, three options were considered:

**Solution 1 — Paid cloud AI services** (e.g. hosted SOC/SIEM AI add-ons, commercial LLM APIs for the reasoning layer)
Not preferable: recurring cost scales with usage and gets expensive fast for continuous log analysis, and since it's online, security log/traffic data has to leave the network to reach the provider — no guarantee over data-in-transit safety, which is a real problem for a tool meant to analyze sensitive SOC data in the first place.

**Solution 2 — Run a full open-weight security LLM** (e.g. Cisco Foundation-Sec-8B) as the core reasoning/detection engine
Better on cost and data privacy than Solution 1 since it can run locally, but it requires dedicated hardware (GPU, sufficient VRAM/RAM) to run at usable speed — not something guaranteed to be available, and overkill if the model is doing detection work that simpler, purpose-built models can do far more cheaply.

**Solution 3 — This project's approach (chosen)**
Use several small, specialized DL/ML models — each scoring one narrow signal type (network, logs, URLs, user behavior, etc.) — combined with deterministic rules and lookups for anything that doesn't need learning. A small language model is used only at the very end, to turn already-structured findings into a readable summary and response guidance, not to do detection itself. This keeps everything running locally on modest hardware, avoids sending sensitive data anywhere external, and avoids paying for a service — while still producing the same end deliverable: prioritized, evidence-backed incidents instead of raw alert noise.

---

## 3. Full Architecture

```
Log sources (Firewall, Windows, Linux, Apache/web)
        │
        ▼
      Kafka  (message queue / async inter-service messaging)
        │
        ▼
      Parser — Fluent Bit  (normalize to ECS — Elastic Common Schema)
        │
        ▼
   OpenSearch  (index + storage)
        │
        ▼
   Enrichment  (attach IOC matches, asset criticality, CVE → CAPEC → ATT&CK context)
        │
        ▼
 Correlation Rules — Pass 1 (raw)  (Sigma rules on enriched raw events → candidate alerts)
        │
        ▼
  Alert Generator  (builds structured Alert objects: evidence, timestamps, host/user, source)
        │
        ▼
    AI Models  (one score per alert, per signal type — see Section 5)
        │
        ▼
 Correlation Rules — Pass 2 (predictions)  (threshold each model's score → cross-model rules,
        │                                   e.g. "2+ models fired on same host in 5 min → escalate")
        ▼
 Incident Aggregator  (joins escalated alert IDs back to full evidence from Alert Generator;
        │              groups by host/user/time window; attaches MITRE ATT&CK technique tag)
        ▼
   SLM Summarizer  (turns incident JSON into a narrative, and generates a guided response
        │            playbook grounded in D3FEND/NIST templates — see Section 7)
        ▼
  Ticket + Dashboard  (stored ticket, shown on a React/Angular frontend)
```

### Why two correlation passes, not one?
- **Pass 1** runs on raw evidence, before any model has produced a score — it can't reason about predictions that don't exist yet.
- **Pass 2** runs on model *outputs* (scores/probabilities) and applies its own rules ("if signal A and signal B both fire on the same entity, escalate"). This is more explainable than blending four different numbers into one weighted score, which is a black box that's hard to defend and hard to tune without labeled incident data.

### Why the Incident Aggregator takes input from *both* the Alert Generator and Correlation Pass 2:
Pass 2 only outputs a verdict ("these alert IDs got escalated together"), not the full evidence behind them. The Aggregator joins on alert ID to pull the complete alert record (raw context, timestamps, host/user) for every escalated ID, so the final incident — and later the SLM summary and playbook — is detailed rather than thin.

---

## 4. Dataset

**No real SIEM/network data is available, so use a public dataset that simulates one.** Beyond general-purpose SOC simulation data, two entries below are the *exact* datasets each tool's own creators used to build and validate it — testing against the same distribution the tool was benchmarked on, rather than a generic substitute.

| Dataset | Why | How it will be used |
|---|---|---|
| **Splunk BOTS (Boss of the SOC)** — primary choice | Real simulated SOC investigation scenarios with correlated attack storylines, across Windows, Zeek, Suricata, Sysmon, and Stream logs. Free, downloadable, closest thing to real SOC data available publicly. | Raw lines of four source types (Cisco ASA firewall, Windows Security, Linux auth, Apache access) are extracted from a temporary Splunk container and replayed into Kafka as the main log stream, one simulated machine per source on the virtual subnet. The pipeline only knows our own source labels, not Splunk sourcetypes. It feeds the parser, correlation rules, DeepLog (Windows/Linux logs) and the UEBA/authentication rules. Kitsune does not use BOTS: it needs raw packets, and BOTS only has Splunk Stream metadata, so Kitsune uses the UCI dataset. Its known attack storylines double as ground truth to validate the correlation rules and the final incidents. |
| **OTRF Security Datasets ("Mordor")** — secondary | ATT&CK-mapped datasets in JSON/EVTX, built for detection engineering and correlation testing. | Used to test and tune the Correlation Rules (raw) stage and the MITRE technique lookup table, since each sample is already tagged with the ATT&CK technique it represents. |
| **Kitsune Network Attack Dataset (UCI ML Repository)** — dedicated match for Kitsune | Published by Kitsune's own authors: nine full network-attack captures (reconnaissance, MitM, DoS, botnet) from a real IP-based surveillance system and IoT network, over 27M labeled packet instances, already in the 115-feature AfterImage format Kitsune's code expects. | Fed directly into Kitsune for evaluation — results are directly comparable to the original paper's, since it's the same data distribution the tool was designed and benchmarked against. |
| **LogHub — HDFS_v1 / OpenStack** — dedicated match for DeepLog | Hosted by `logpai/loghub`: the exact datasets DeepLog's original paper evaluated on. HDFS_v1 is labeled, session-grouped by `block_id` (11M+ lines); OpenStack includes both normal and injected-failure cases. Full raw logs require a short access request via Zenodo — submit this on day one, not when the data is actually needed. | Parsed into log-key sequences (via Drain3) and used to train/evaluate DeepLog exactly as its original paper did, giving a directly comparable result. |
| **CICIDS2017 / UNSW-NB15** — for the network anomaly layer | Standard labeled network-flow datasets, useful if you want a supervised model alongside Kitsune. | Used to benchmark/validate Kitsune's unsupervised anomaly scores against labeled ground truth, and optionally to train a supervised network classifier as a second opinion next to Kitsune. |
| **Atomic Red Team + Sysmon** — supplementary, for a self-generated live demo scenario | Run real ATT&CK techniques in a VM and log them, giving you a labeled dataset you built yourself — strong talking point since it shows you can produce evidence, not just consume someone else's. Best treated as one live demo scenario alongside the datasets above, not the main data source, since building a realistic lab well takes real time. | Used to generate custom process-create/Sysmon event logs to test the process-behavior rules, and to stress-test the pipeline end-to-end with attacks you triggered yourself and can fully explain. |

---

## 5. AI / ML Models — one per signal type

| Data type | Model | Output | ML? | Pretrained? |
|---|---|---|---|---|
| Network flows | **Kitsune** (autoencoder ensemble, KitNET) | Anomaly score | Yes — lightweight, unsupervised, real-time on CPU | No — no shipped weights; it learns "normal" online from your own traffic as it runs |
| Windows/Linux logs | **DeepLog** (LSTM on log key sequences) | Log anomaly score | Yes — train yourself on parsed log templates (e.g. via Drain3) | No — no standard pretrained checkpoint exists; log formats vary too much between environments, so you train it on your own parsed BOTS logs |
| PE files / attachments | **EMBER-trained classifier or MalConv** | Malware probability | Yes — only if the dataset actually includes file samples; skip otherwise rather than fake it | Partial — the EMBER repo ships the dataset *and* a baseline pretrained classifier you can use directly; MalConv would need training yourself on EMBER if used instead |
| URLs / domains | **DomURLs_BERT** | Malicious URL probability | Yes — pretrained BERT-based encoder, inference-only on CPU | Yes — downloaded directly from Hugging Face, usable as-is or fine-tuned further |
| User behavior | **Baseline anomaly detector** | Anomaly score | Yes — simple statistical baseline (rolling average / z-score) per user, not a heavy model | N/A — not a model with weights; it's computed fresh from your own historical data, nothing to download |
| Process behavior | **Rules + simple anomaly detection** | Flag/score | Partial — start with rules on Sysmon process-create events, add a lightweight anomaly baseline later; full sequence/graph modeling is a stated future direction, not part of this build | N/A — rule-based, plus a self-computed baseline if the anomaly layer is added |
| Authentication | **Correlation rules + optional ML** | Pattern match / anomaly score | Mostly no — impossible travel, brute force, password spray are rule territory; ML baseline on login time/geo/device is optional | N/A — rule-based; the optional ML piece would be a self-computed baseline, not a downloaded model |
| Threat intelligence | **External lookup** | Reputation | No — static/free IOC feed, no model | N/A — data feed, not a model |
| Asset context | **Asset inventory lookup** | Metadata (criticality) | No — a JSON/CSV you maintain, no model | N/A — static reference data, not a model |
| Vulnerability context | **CVE → CAPEC → ATT&CK lookup** | Attack pattern / technique | No — deterministic chain lookup using published NVD/MITRE mappings | N/A — published mapping data, not a model |
| MITRE ATT&CK mapping | **Rule lookup** (rule ID → technique ID), embeddings as fallback | Technique ID | Mostly no — since correlation rules already encode known patterns, a static lookup table is simplest; reserve a small sentence-transformer (e.g. all-MiniLM) only for mapping free-text summaries that have no matching rule | N/A for the lookup; **Yes** for the embeddings fallback — all-MiniLM is downloaded pretrained and used off-the-shelf |

**Design principle:** only 4–5 of these signal types actually run a trained model — the rest are deterministic. That's what keeps the whole system runnable on a laptop while still covering realistic SOC breadth.

**Note on process behavior:** kept intentionally simple (rules + a lightweight anomaly baseline) rather than a full sequence/graph model, to stay within the hardware and time constraints of this project. Sequence/graph-based process modeling is noted as future work rather than attempted here.

---

## 6. SOAR-Style Playbook Generation

Scoped deliberately as **guided playbooks for a human analyst**, not automated remediation. Automated actions (isolating a host, blocking an IP) require live integrations with production tools this project won't have access to, and an unsupervised system taking destructive action on infrastructure it doesn't fully control is a real risk, not just a scope question. This delivers the same core value — telling someone exactly what to do — without that risk.

### How it's generated without hallucination risk
1. An incident is already tagged with a MITRE ATT&CK technique (from Section 5's mapping step).
2. That technique ID is looked up in a small **playbook template library** (JSON/YAML), seeded from:
   - **MITRE D3FEND** — a free, NSA-funded knowledge graph that bidirectionally maps defensive countermeasures to ATT&CK techniques, organized into seven tactical categories (Model, Harden, Detect, Isolate, Deceive, Evict, Restore).
   - **NIST SP 800-61** (Computer Security Incident Handling Guide) and **CISA's published incident response playbooks** — both free, public, standard references.
3. The generic template plus this specific incident's evidence (host, timestamp, affected user) is passed to the **SLM Summarizer** (Section 7), which personalizes the generic steps into a concrete checklist — e.g. "Isolate host WIN-DC01 from the network," "Reset credentials for user X."

### Remediation guidance (not generated patches)
For CVE-linked incidents, the system retrieves the **official patch/mitigation** already published by NVD or the vendor advisory, and has the SLM present it clearly — it does not generate a patch itself. Automated patch generation is an unresolved, actively-researched problem, and a model-written fix with no test suite to validate it against is a liability rather than a feature.

**The pattern is consistent with the rest of the project:** rules and lookups decide what's true (which countermeasure category, which official patch); the model only rephrases it for a human reader.

### Why this is not an agentic service
Worth stating explicitly, since it came up as a team concern: "agentic" specifically means a system where a model *autonomously decides what to do next* — picks which tool to call, loops, or re-plans based on intermediate results without a human in between. That's not what happens here. The flow is one deterministic lookup (technique ID → template) followed by exactly one SLM call (template + evidence → text) — no loop, no autonomous tool selection, no multi-step planning. It's structurally identical to the SLM Summarizer in Section 7: structured input in, readable text out, single pass. The more accurate term is **retrieval-augmented generation (RAG)** or grounded generation, not agentic AI — this keeps the project's "lightweight, auditable, no autonomous action" principle fully intact.

---

## 7. SLM Summarizer — Model Choice

The final-stage model was deliberately switched from a full security-specialized LLM to a small, general-purpose language model, because its job — turning already-structured incident JSON into a narrative and a playbook — is a templated language-generation task, not open-ended security reasoning. That reasoning was already done upstream by the rules and AI models.

| | Foundation-Sec-8B-Instruct (rejected for this role) | Chosen: small general-purpose SLM |
|---|---|---|
| Size | 8B | 1B–3.8B |
| RAM (4-bit) | ~5–6GB | ~1–3GB |
| Domain specialization | Purpose-built on security corpus | General-purpose, sufficient for a fixed template |
| Best for | Open-ended security reasoning/Q&A | Narrow, structured-input-to-text tasks |

**Primary choice: Phi-3.5-mini (3.8B, Microsoft, MIT license).** Instruction-tuned, strong at structured/logical tasks, handles long context (up to 128K tokens) for long evidence bundles, runs comfortably on modest hardware.

**Fallbacks if hardware is tighter than expected:** Llama 3.2 3B Instruct (close alternative, well-supported in Ollama/llama.cpp), or Qwen3.5-0.8B / Gemma 3 1B IT for genuinely constrained, edge-class hardware.

**The trade-off to state plainly if asked:** giving up Foundation-Sec-8B's built-in security vocabulary in exchange for speed and resource headroom is defensible because the SLM isn't detecting or reasoning about raw security data — it's narrating a JSON object the pipeline already produced.

---

## 8. Build Plan — 4 Parts, 2 Weeks Each

Structured as **4 parts, ~2 weeks each**, chosen to line up with the natural layer boundaries already in the architecture (Section 3) rather than an arbitrary split. Given a lower-trust team dynamic, the whole team focusing on one visible part at a time (rather than four people working separate parts in parallel) trades some speed for making stalled work visible early — worth it in this situation specifically.

### Part 1 (Weeks 1–2) — Kafka, Parser, Enrichment
- Docker Compose: Kafka (or Redpanda, lighter), OpenSearch, Postgres (for tickets).
- Replay: raw BOTS lines for four source types are extracted once from a temporary Splunk container, then replayed into Kafka by one simulated machine per source (see "Part 1 as built" below).
- Parser: **Fluent Bit**, config-driven (`fluent-bit.conf` + `parsers.conf`), normalizes incoming events to structured fields via one regex parser per source type.
- Enrichment worker: attach static asset-criticality lookup, static IOC blocklist, and CVE → CAPEC → ATT&CK context to events.
- Services communicate over Kafka using **async consumers** (`aiokafka` + FastAPI's async-native support) rather than polling on a schedule, so each worker reacts to new events as they arrive.

**Checkpoint:** raw logs land in OpenSearch, correctly normalized and enriched. Nothing smart yet, but the backbone is real and demoable.

#### Part 1 as built (Kafka ↔ Fluent Bit ↔ OpenSearch, virtual subnet, log replay)
- **Stack:** Docker Compose on a bridge network `soc-net` (10.0.0.0/24) with Redpanda, OpenSearch, Fluent Bit, the enrichment worker and four simulated machines with fixed IPs.
- **Four sources, our own labels:** `cisco_asa` (firewall), `windows_security`, `linux_auth`, `apache_access`. Each simulated machine replays only its own source with its own IP. The pipeline never sees a Splunk sourcetype.
- **Raw in, parsed out:** the extractor writes raw lines untouched into an envelope (`sourcetype`, `host`, `source_ip`, `event_time`, `raw`); the replay adds a stable `event_id`, used as the document id downstream so re-runs never duplicate. Fluent Bit routes by label, applies the matching regex parser, and keeps the original line in `raw`. A line that fails its parser is still indexed.
- **Real attack window:** the replayed window is 2018-08-20 09:45–11:50 UTC (BOTS v3 attack chain: C2 contact, `svcvnc` admin account created, network scan, tool download), so Part 2 correlation has real events to detect. Times are UTC. Verified against the raw BOTS data: PowerShell on FYODOR-L runs `net user /add svcvnc` at 10:08:17 UTC, followed by Security events 4720 and 4732 (Users, then Administrators). The extractor checks for these markers because a copy extracted 4 hours late (a timezone slip) silently missed the whole chain.
- **Known limits (say so openly):**
  - The Windows parser reads the Splunk forwarder's multi-line text rendering of Security events. A native Winlogbeat/XML/JSON feed would need a different parser behind the same routing.
  - Syslog parsers accept an optional `<PRI>` prefix, classic or ISO timestamps; lines that still do not match are indexed unparsed rather than lost.
  - Transport is simulated: the replay writes straight to Kafka instead of sending syslog over the network.
  - The Linux and web sources are small in this window; the hoth Linux attack logs sit in a separate `syslog` sourcetype that is not yet a source.
  - `@timestamp` is ingestion time; the original event time is in `event_time`.
- **Verification used:** after each replay, count documents per source and count documents that are missing a field their parser should extract (should be 0). This caught the Windows `VSSAudit` event shape.

#### Enrichment as built
- **Flow:** Fluent Bit keeps writing parsed records to `soc-events` and also sends them to the Kafka topic `parsed-logs`. An async worker (`aiokafka`) maps them to ECS fields, adds context and writes `soc-enriched`. Offsets are committed only after OpenSearch accepted the batch (at-least-once); `backfill.py` re-enriches `soc-events` after a change to the reference data, with the same document ids.
- **Context attached:** IOC matches (`threat.matches`), asset criticality (`asset.*`, `asset.max_criticality`), CVE → CWE → CAPEC → ATT&CK for CVEs on the involved assets (`vulnerability`), and a cheap technique hint from the Windows event code / SSH action (`threat.technique_hint`), which is a hint, not a verdict.
- **Hybrid threat intel (details: `docs/INTEL.md`):** Tier 1, `intel/sync_feeds.py`, downloads public bulk data on demand into `enrichment/data/feeds/`: MITRE ATT&CK and CAPEC, CVE Program records (CWE, CVSS), CISA KEV, FIRST EPSS, the Center for Threat-Informed Defense KEV → ATT&CK mappings, and abuse.ch / Spamhaus blocklists. The worker stays offline and reads those files. Tier 2, `intel/lookup.py`, looks up only the public IPs and domains of alerts in Shodan InternetDB, AbuseIPDB, CrowdSec, AlienVault OTX and VirusTotal (GreyNoise keyless, best effort), with a cache, quotas counted from an audit log, an off/cache/live switch, and fail-open behaviour. A malicious reputation adds 1 to an incident's priority but never escalates on its own. CVE → ATT&CK uses the expert CTID mapping and not CWE → CAPEC → ATT&CK, which, tested on our CVEs, gave no technique for three of four and unrelated ones for broad CWEs.
- **Honest limits:** the CVEs on assets are simulated demo exposures. Where the CTID mapping has no entry (Heartbleed, EternalBlue) the ATT&CK technique stays analyst-assigned and is labelled so. Online reputation is current reputation, not evidence about 2018 traffic. The IOC list ships empty: indicators must come from outside the events the rules already see, otherwise the IOC rule re-detects the same events. For firewall events the firewall is recorded as the observer and does not set `max_criticality`; internal IPs in `assets.csv` are still to be filled in so firewall traffic picks up real asset criticality.

#### Fifth source: Sysmon (as built)
- BOTS v3 Sysmon (`XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`) is replayed as `sysmon` by `sim-endpoint` (10.0.0.14). Fluent Bit lifts the envelope (EventID, time, computer); enrichment reads every `<Data>` field into ECS (`process.*`, `process.parent.*`, `user.*`, network, file, registry, DNS).
- It is where the attack is visible end to end: Edge -> Empire PowerShell stager (C2 45.77.53.176) -> fodhelper UAC bypass -> `svcvnc` -> scheduled task as SYSTEM -> `hdoor.exe` scan -> firewall disabled -> Struts exploit against the inventory web server.
- Encoded PowerShell is decoded in enrichment; IPs, URLs and domains inside it are matched against IOCs and handed to the reputation lookup.
- The extractor limit per event was raised from 8 KB to 64 KB: every Sysmon event over 8 KB in the attack window is an attack event (the stagers).

#### Part 2b progress (AI models / signals): see `docs/MODELS.md`
- The benchmarking handoff was checked: the synthetic auth/UEBA/process results measure the data generator (attacks never overlap normal activity, attackers use separate address ranges), Kitsune separates attack from benign barely better than chance, and DeepLog's recall was under-counted by window-level labels.
- Process behavior was rebuilt on standard published indicators and evaluated on real BOTS Sysmon with process-tree labels: 0.95 precision / 0.88 recall in the attack window (indicators chosen knowing the attack), 0.11% false-positive rate on held-out hours; the benchmark's own rules scored 0.30 / 0.17 on the same data.

- SigmaHQ from the team's rules pack runs as a third signal on Sysmon: 1,296 curated process-creation rules, evaluated in Python on the original Sysmon field names, chosen without attack labels (level and a benign baseline hour). Alone: 0.34 recall, 0.47% false-positive rate; with the process model: 0.95 recall. It names the attack ("Empire PowerShell UAC Bypass") and corroborates the model on FYODOR-L. Details: `docs/MODELS.md`.

#### Part 2a as built (Correlation Pass 1 + Alert Generator)
- **Rules:** standard Sigma YAML in `detection/rules/` (SSH brute force, Windows failed-logon brute force, account created, member added to a group, firewall port scan / persistent denies, web error burst, IOC activity). pySigma converts each detection rule to an OpenSearch Lucene query; `event_count` and `value_count` correlations (threshold inside a time span, grouped by a field) are evaluated in Python because the Lucene backend has no correlation support.
- **Alerts:** one document per rule hit in the `alerts` index with rule, ATT&CK technique/tactic, time window, entity (host/user/source IP), max asset criticality, IOCs, evidence event ids and up to 3 raw samples, and an empty `scores` object for the AI models. Ids are deterministic, so re-runs overwrite.
- **Deviation from the plan:** it runs as a one-shot batch job over the index, not as a streaming consumer. Fine for replayed data; a streaming version is future work.

#### Part 3 as built, without model scores (Pass 2 + Incident Aggregator)
- Alerts are grouped by entity (source IP, else host) when they fall within 30 minutes of each other. A group becomes an incident if 2+ **independent** rules fired (each brings events the others do not already cover) or any alert is high/critical.
- Priority is a readable formula: highest rule level (1–3) + 1 if corroborated + 1 if an involved asset has criticality ≥ 4 + 2 if a successful login from the same source followed within an hour. 6+ critical, 5 high, 3–4 medium.
- Kill-chain breadth: +1 when the incident's alerts span 3 ATT&CK tactics, +2 for 4 or more. With the process model, the FYODOR-L compromise (execution, privilege escalation, persistence, defense evasion; corroborated by Sysmon and Windows Security) is critical instead of medium on a criticality-2 laptop.
- Cross-model rules ("2+ models fired on the same host") plug into the same stage once Part 2b produces scores.

### Part 2 (Weeks 3–4) — Correlation Rules (raw), Alert Generator, AI Models
- Correlation Rules (raw): Sigma rules (+ pySigma) evaluated against OpenSearch (ElastAlert2, or a scheduled Python script).
- Alert Generator: builds structured Alert objects with full evidence, writes to an `alerts` store.
- AI Models, built one at a time in increasing order of effort:
  1. Kitsune (existing open-source repo, evaluated against the dedicated UCI Kitsune Network Attack Dataset)
  2. DeepLog (trained on LogHub's HDFS_v1/OpenStack, parsed via Drain3)
  3. Baseline UEBA (plain Python/pandas rolling stats)
  4. Auth rules (same rule engine as above)
  5. DomURLs_BERT (HuggingFace `transformers`, inference only)
  6. EMBER/MalConv — only if the dataset provides file samples

**Checkpoint:** raw logs → enriched → rule-based alerts → scored by 2–3 working models. A full set of six is not required for a credible checkpoint.

### Part 3 (Weeks 5–6) — Correlation Rules (predictions), Incident Aggregator
- Threshold each model's score into yes/no.
- Apply cross-model rules (e.g. "2+ models fired on the same host within 5 min → escalate").
- Incident Aggregator: join escalated alert IDs back to full evidence, group by host/user/time window (simple groupby is fine for an MVP), attach MITRE technique tag via the rule lookup table.

### Part 4 (Weeks 7–8) — SLM Summarizer, Playbook, Ticket & Dashboard
- SLM summarizer: one prompt template turning incident JSON (evidence + scores + ATT&CK tag) into a narrative.
- Playbook generation: technique ID looked up in the D3FEND/NIST-seeded template library, personalized by the same SLM — a single deterministic lookup plus one model call, not an agentic/looping process (see Section 6).
- Model: **Phi-3.5-mini** run locally via Ollama, quantized if needed. Use a hosted API as a fallback for the demo only if local inference isn't feasible — be upfront about which was used and why.
- Ticket: write incident + summary + playbook to Postgres.
- Dashboard: React or Angular (Angular is fine — no need to force React if it costs time) hitting a FastAPI backend.

### Target "done" state
Full pipeline — ingestion → enrichment → correlation (raw) → 2–3 AI models → correlation (predictions) → aggregator → SLM summary + playbook → ticket → dashboard — working end-to-end on the recommended datasets. Everything else (remaining models, feedback loop, embeddings fallback for MITRE mapping, AWS extension) is legitimate stated future work.

---

## 9. Tech Stack Summary

| Purpose | Technology |
|---|---|
| Ingestion / messaging | Kafka (or Redpanda), async consumers via `aiokafka` |
| Log parsing | **Fluent Bit** (config-driven, Kafka in/out plugins, regex-based parsing per sourcetype) |
| Storage/search | Elastic / OpenSearch |
| Detection rules | Sigma + pySigma (+ ElastAlert2 or custom Python) |
| ATT&CK mapping | Rule → technique lookup table |
| Vulnerability context | CVE → CAPEC → ATT&CK lookup |
| ML models | Kitsune, DeepLog, HuggingFace `transformers` (DomURLs_BERT), pandas (baseline UEBA) |
| Playbook grounding | MITRE D3FEND + NIST SP 800-61 / CISA playbooks |
| SLM (summary + playbooks) | Phi-3.5-mini (local, Ollama) — Llama 3.2 3B / Qwen3.5-0.8B / Gemma 3 1B as fallbacks |
| Secrets management | HashiCorp Vault |
| Dashboard authentication | JWT (FastAPI) or Keycloak — separate from Vault, which secures backend credentials, not user login |
| Backend | Python (FastAPI) |
| Database | Postgres |
| Frontend | React or Angular |
| Source control | GitLab (repo, branch protection, merge requests) |
| CI/CD | GitLab CI/CD (`.gitlab-ci.yml` — lint, test, build on every push/merge request) |
| Containerization | Docker + Docker Compose (every service containerized, one shared environment for the team) |

**Language choice:** Python end to end for every custom-written service (enrichment, correlation, AI models, FastAPI), JS/TS only where unavoidable — the frontend. **One deliberate, scoped exception: Fluent Bit for the Parser stage.** It's a named, widely-used open-source log processor (CNCF graduated, C-based, minimal resource footprint) rather than custom code — chosen specifically because it's config-driven (`fluent-bit.conf` + `parsers.conf`), not a service the team writes or debugs in another language. This keeps the "no new integration surface" principle intact in spirit: there's no Fluent Bit *code* to maintain, just two config files, and its Kafka-in/Kafka-out plugins mean it slots into the same message contract every other service already uses. Every other backend component remains Python; splitting custom logic across multiple languages (e.g. Go for ingestion) was considered and still avoided for the reasons below.

At this project's data volume, Python isn't a performance bottleneck, and every added language *for custom code* is a new integration surface (serialization, error handling, separate dependency chains) that increases risk without a corresponding benefit — particularly given the team's coordination constraints. Worth a spoken line in the presentation: a Go-based Kafka consumer would be the natural scaling upgrade if this needed production-level throughput, but Python is sufficient and simpler at this scale.

---

## 10. Cloud Extension — AWS (Dropped, No Longer Applicable)

An optional AWS-based extension (S3 archival, SNS/SES notifications, CloudWatch metrics, an Amazon Bedrock fallback for the SLM) was previously scoped as a decoupled, purely-additive bonus layer riding on the existing Kafka bus, never in the critical path. Since the AWS-tied subject was cancelled, this extension is no longer relevant to any grading requirement and is not part of the current plan. Kept here only as a record — the architecture in Section 3 remains fully self-contained and was never dependent on it.

---

## 11. Talking Points

- **Alert fatigue is the problem being solved.** Analysts face thousands of alerts/day with a large share left uninvestigated; this system reduces that to a handful of prioritized, evidence-backed incidents.
- **Why multiple small models instead of one big one:** each model is tuned to the statistical shape of one specific data type, keeps inference light enough for limited hardware, and keeps the reasoning traceable — a wrong SLM output is a badly-worded ticket, not a missed detection, because detection stays deterministic and auditable.
- **Two correlation passes, not one fusion score:** rule-based cross-model correlation is explainable ("3 independent signals flagged the same host") in a way a single blended number isn't, and doesn't require labeled data to tune weights.
- **LLM → SLM was a deliberate downgrade, not a compromise:** the model's job is narrating structured findings, not reasoning about raw security data, so a small general-purpose model is sufficient and far lighter on resources.
- **SOAR is guidance, not automation:** response playbooks are generated for a human analyst to follow, grounded in D3FEND/NIST templates rather than freely generated — deliberately avoiding the risk of an unsupervised system taking destructive action.
- **Be upfront about scope choices:** process behavior uses simple rules plus a lightweight anomaly baseline rather than full sequence/graph modeling — a stated design decision, not a gap glossed over.

---

## 12. Architecture Diagram

```mermaid
flowchart TD
    A["Log Sources<br/>Firewall, Windows, Linux, Apache"] --> B["Kafka<br/>Async Messaging"]
    B --> C["Parser<br/>Normalize to ECS"]
    C --> D["OpenSearch<br/>Index &amp; Storage"]
    D --> E["Enrichment<br/>IOC, asset context, CVE→CAPEC→ATT&amp;CK"]
    E --> F["Correlation Rules — Pass 1 (raw)<br/>Sigma pattern matching"]
    F --> G["Alert Generator<br/>Structured alert objects"]
    G --> H["AI Models<br/>Kitsune, DeepLog, DomURLs_BERT,<br/>UEBA baseline, auth rules, ..."]
    H --> I["Correlation Rules — Pass 2 (predictions)<br/>Cross-model rules"]
    G -.full evidence.-> J
    I --> J["Incident Aggregator<br/>Group by entity + MITRE tag"]
    J --> K["SLM Summarizer<br/>Narrative + D3FEND/NIST-grounded playbook"]
    K --> L["Ticket &amp; Dashboard<br/>React / Angular"]
```

This mirrors the pipeline in Section 3, laid out as connected layers so the flow — and the two separate inputs into the Incident Aggregator (escalation verdicts from Pass 2, full evidence from the Alert Generator) — can be read at a glance. Most markdown viewers (GitHub, VS Code, Obsidian, etc.) render this automatically; if a viewer doesn't support Mermaid, the code block itself is still readable as a labeled flow.
