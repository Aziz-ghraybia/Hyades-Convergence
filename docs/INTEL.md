# Threat intel: the hybrid design

Two tiers, split by volume and by what may leave the network.

| | Tier 1: local snapshots | Tier 2: live lookups |
|---|---|---|
| Applies to | every event (tens of thousands) | alert entities only (a few dozen) |
| When it goes online | when you run `sync_feeds.py` | when you run `lookup.py` with `INTEL_MODE=live` |
| What leaves the network | nothing but downloads | public IPs and domains only, every request audited |
| Used by | enrichment worker (reads local files) | alerts (`intel`) and incident priority |
| Works offline | yes, with the last snapshot | yes, from the cache (`INTEL_MODE=cache`) |

## Tier 1: `intel/sync_feeds.py`

```
docker compose run --rm intel python sync_feeds.py            # all sources
docker compose run --rm intel python sync_feeds.py --only kev cve
docker compose run --rm intel python sync_feeds.py --check        # every source reachable? downloads 1 byte each
docker compose restart enrichment                              # load the new files
docker compose run --rm enrichment python backfill.py          # re-enrich events already indexed
```

| Source | What it gives | URL |
|---|---|---|
| MITRE ATT&CK (enterprise) | technique names and tactics | github.com/mitre/cti |
| MITRE CAPEC | CWE -> CAPEC (context only) | github.com/mitre/cti |
| CVE Program records | description, CWE, CVSS (CISA ADP) | github.com/CVEProject/cvelistV5 |
| CISA KEV | known-exploited flag, date, ransomware use | github.com/cisagov/kev-data (cisa.gov fallback) |
| CTID KEV mappings | CVE -> ATT&CK, made by experts | github.com/center-for-threat-informed-defense/mappings-explorer |
| FIRST EPSS | exploit probability | api.first.org |
| abuse.ch Feodo Tracker | botnet C2 IPs | feodotracker.abuse.ch |
| abuse.ch URLhaus | domains hosting malware (online URLs only) | urlhaus-api.abuse.ch v2 export, **needs `ABUSECH_AUTH_KEY`** |
| Spamhaus DROP | hijacked / criminal IP ranges | spamhaus.org |

Output in `enrichment/data/feeds/` (the worker reads these; never edit them by hand):
`cve_catalog.json`, `attack_techniques.json`, `ioc_feeds.csv`, `ioc_networks.csv`, plus
`manifest.json` (status, time and count per source) and `src/` (one snapshot per source).

**A failed source keeps its previous snapshot.** The failure is written to `manifest.json`
and the other sources still update. `--build-only` rebuilds the outputs without downloading.

**Hand-written files still win where they should.** `ioc.csv` (hand-curated) overrides the feeds
on conflicts. `cve_context.json` keeps the analyst's ATT&CK choice for CVEs that have no expert
mapping (labelled `attack_basis: analyst-assigned`). Synced facts (CWE, CVSS, KEV, EPSS)
replace the hand-written ones: on the first sync this corrected Heartbleed from CWE-119 to
CWE-125 and Struts from CWE-20 to CWE-755.

**Why CVE -> ATT&CK does not go through CWE -> CAPEC.** Checked on our four CVEs: the chain
gave no technique for three of them, and for CWE-20 it gave seven unrelated techniques
(masquerading, code signing...). The CTID mapping gives Struts T1190 -> T1059 -> T1005 and
Shellshock T1190/T1133 -> T1059.004. CAPEC is kept as context, and dropped when the CWE is so
broad (more than 8 patterns) that the list would mislead.

## Tier 2: `intel/lookup.py`

Run order: `engine.py` -> `process_model.py` -> `lookup.py` -> `incidents.py`. Re-running a detector
rewrites its alerts, so run `lookup.py` again after it (answers come from the cache, no new requests).
Process-model alerts also carry `observables`: IPs/domains decoded from encoded PowerShell (the C2).

```
docker compose run --rm intel python lookup.py --test            # connectivity: each key, HTTP status, why it fails
docker compose run --rm intel python lookup.py --check 8.8.8.8   # full lookup of one IP, touches nothing
docker compose run --rm intel python lookup.py --dry-run         # list what would be sent
docker compose run --rm intel python lookup.py                   # enrich all alerts
```

| Provider | Key | Free limit (checked 2026-12) | Cached for | Verdict rule |
|---|---|---|---|---|
| Shodan InternetDB | none | free, non-commercial (self-limit 2000/day) | 7 days | suspicious if tagged malware/c2/compromised |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | 1,000 checks/day | 1 day | malicious at score >= 75, suspicious >= 25 |
| CrowdSec CTI | `CROWDSEC_API_KEY` (free console account) | 120 lookups/month | 7 days | its own reputation; false-positive classes = benign. Also gives behaviours and ATT&CK techniques per IP |
| AlienVault OTX | `OTX_API_KEY` (free account) | generous (self-limit 1000/day) | 1 day | >= 3 pulses = suspicious (never malicious: pulses are noisy); allowlisted = benign |
| VirusTotal | `VT_API_KEY` | 500/day, 4/minute, non-commercial | 1 day | malicious at >= 3 engines, suspicious >= 1 |
| GreyNoise Community | none needed (its free key requires a work email) | small unauthenticated daily limit; 50/week assumed | 7 days | its own classification; RIOT = benign |

GreyNoise is kept as a best-effort extra because it answers without a key; CrowdSec covers the
same question ("is this a mass scanner or something targeted?") with a personal account.
`INTEL_PROVIDERS` in `.env` limits which providers are used (empty = all that are enabled).

"unknown" means no evidence either way, never "clean". Only GreyNoise can say "benign".

### The five rules
1. **Only public indicators leave.** Globally routable IPs and public domains. Private IPs,
   host names, user names and anything under `INTERNAL_DOMAINS` are never sent (`intel/common.py`).
2. **Every answer is cached** in the OpenSearch index `intel-cache`, per provider and indicator.
3. **It fails open.** Network down, wrong key, quota reached: that provider is marked
   `unavailable` or `quota_exhausted` for that indicator and the run continues.
4. **One switch:** `INTEL_MODE` in `.env` = `off` / `cache` (default, sends nothing) / `live`.
   Use `cache` for the defence demo so results are the same every time.
5. **Every request that leaves is audited** in `intel-audit` (provider, indicator, host, time,
   HTTP status). Quotas are counted from this log, so they hold across runs.

What was sent, ever:
```
curl -s 'localhost:9200/intel-audit/_search?size=50&sort=@timestamp:desc&_source=@timestamp,provider,indicator,status&pretty'
```

### Effect on incidents
`+1` priority if any alert in the incident has a `malicious` reputation. Reputation never
creates or escalates an incident by itself. Incidents carry `reputation.verdict`, the reasons
and a note.

**Read it as current reputation.** BOTS v3 is from 2018. A lookup today says what an address
looks like now; in eight years it may have been cleaned up or reassigned. Every intel block
says so in its `note`.

## Not reachable from every network
URLhaus needs the free abuse.ch Auth-Key (`ABUSECH_AUTH_KEY`): abuse.ch retired the keyless download
in late 2026 (HTTP 410). The key sits in the URL path, so `sync_feeds.py` masks it in every message,
snapshot and in `manifest.json`. Corporate or campus
proxies may block some hosts; the manifest shows which source failed and why.
