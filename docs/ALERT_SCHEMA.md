# Alert schema (version 1)

Every detector writes the same alert format to the `alerts` index. The format is defined in one place,
`detection/alert_schema.py`:

| Function | Role |
|---|---|
| `make_alert()` | Builds every alert. The three detectors do not assemble alert dicts themselves. |
| `validate()` | Lists every problem with an alert. Tests run it on every alert each detector produces. |
| `TEMPLATE` | The OpenSearch mapping for `alerts*`. Each detector installs it before writing. |

A new detector (DeepLog, UEBA, ...) only has to call `make_alert()`. Incidents, threat intel and the
later AI stages then work with it unchanged.

## Detectors

| `detector` | Code | Input | One alert per |
|---|---|---|---|
| `sigma-rules` | `engine.py` | `soc-enriched`, ECS fields | Rule match, or burst over a threshold per group |
| `model:process_behavior` | `process_model.py` | Sysmon process creation | Host and 30-minute window with flagged processes |
| `sigmahq` | `sigmahq_job.py` | Sysmon `winlog.event_data` | Host and 30-minute window with SigmaHQ matches |
| `model:kitsune` | `kitsune_job.py` | Packet records from a network sensor (Kafka `packets`); forwards anomalous packets through enrichment | Device and 30-minute window where at least 50 packets and 10% of its traffic are anomalous |
| `model:domurls` | `domurls_job.py` | DNS lookups in `soc-enriched` (`event.dataset: dns`) | Client IP and registrable domain whose DomURLs score is at or above the trained threshold (domain not internal, not in the known list) |
| `model:ueba` | `ueba.py` | Sign-ins and cloud activity (Azure AD, Office 365, CloudTrail, VPN, SSH) | User + source IP and 30-minute window with an unusual event |

## Fields

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | int | `1`. Increase it when the meaning of a field changes. |
| `alert_id` | keyword | `ALR-` + 16 hex. A hash of detector, rule, entity, start time and first event, so a re-run overwrites the alert instead of duplicating it. |
| `@timestamp` | date | Time of the first event (attack time, not processing time). |
| `created` | date | When the detector wrote the alert. |
| `status` | keyword | `new`. Later: `triaged`, `closed`, `false_positive` (tickets). |
| `detector` | keyword | Which detector produced it (table above). |
| `rule.id` / `rule.name` | keyword | Stable identifier and short name (`win_account_created`, `process_behavior`, `sigmahq`). |
| `rule.title` | text | Human-readable title. |
| `rule.level` | keyword | `low`, `medium`, `high` or `critical`. |
| `rule.description` | text | Optional. |
| `rule.technique` / `rule.tactic` | keyword[] | ATT&CK IDs (`T1136.001`) and tactic names, sorted and deduplicated. |
| `window.start` / `window.end` | date | First and last event. |
| `entity.host` | keyword | Host the activity happened on. |
| `entity.user` | keyword | The account the activity is **about**: the account created, the account logged on, the user a process ran as. |
| `entity.actor` | keyword | The account that **did** it, when the log records one separately (Windows Subject). Omitted when it is the same as `user` or unknown. |
| `entity.source_ip` | ip | Remote address (SSH brute force, firewall). |
| `event_count` | int | Number of events behind the alert (can exceed the evidence: evidence keeps at most 100). |
| `max_criticality` | int | Highest asset criticality among those events (`assets.csv`, 0 if unknown). |
| `ioc` | keyword[] | Indicators in the events that matched the offline IOC feeds. |
| `observables` | keyword[] | Public IPs and domains found in the events (e.g. decoded from encoded PowerShell); input to threat-intel lookups. |
| `evidence.event_ids` | keyword[] | IDs of the events in `soc-enriched` (max. 100). |
| `evidence.sample` | text[] | Up to 3 readable lines: the raw log, or the command line for Sysmon. |
| `scores` | object | Detector scores, e.g. `{"process_behavior": 7}`, `{"sigmahq_rules": 5}`. The AI scoring models will add theirs here. |
| `intel` | object | Added later by `intel/lookup.py`: indicators and `reputation.verdict`. |

An alert must have `entity.host` or `entity.source_ip`, because incidents are grouped on them.

Some fields are specific to one detector and are kept outside the core:

| Field | Detector | Meaning |
|---|---|---|
| `group`, `distinct` | `sigma-rules` | Values the rule grouped on, and distinct values counted (port scan). |
| `indicators`, `max_event_score` | `model:process_behavior` | Indicator → number of events, and the highest event score. |
| `matched_rules` | `sigmahq` | Every SigmaHQ rule that fired: id, title, level, events, technique. |
| `capture`, `packets`, `anomalous_packets`, `forwarded_packets`, `protocols`, `threshold` | `model:kitsune` | Capture name, the device's packets in the window, how many were anomalous, by protocol, and Kitsune's threshold. `forwarded_packets` | how many went into the pipeline. `event_count` = anomalous packets; evidence = 100 of the forwarded ones (in `soc-enriched`). |
| `domain`, `names`, `lookups`, `resolved_ip`, `threshold`, `model` | `model:domurls` | Registrable domain, the names asked (up to 10), how many lookups by this client, the answers, the threshold and model used. `scores.domurls` = the score; `observables` = domain, names, answers (looked up by threat intel). |
| `signals`, `outcomes`, `identity_sources`, `actions` | `model:ueba` | Signal -> number of events, success/failure counts, sources, top actions. |

`make_alert()` refuses detector-specific fields that would overwrite a core field.

## Example (real BOTS v3 event: svcvnc backdoor account)

```json
{
  "schema_version": 1,
  "alert_id": "ALR-5A5CBBA735FB1852",
  "@timestamp": "2018-08-20T10:08:17.000Z",
  "created": "2026-12-13T14:02:11Z",
  "status": "new",
  "detector": "sigma-rules",
  "rule": {"id": "5a1b0c10-0000-4000-8000-000000000005", "name": "win_account_created",
           "title": "Windows local account created", "level": "high",
           "description": "Event 4720, a user account was created.",
           "technique": ["T1136.001"], "tactic": ["persistence"]},
  "window": {"start": "2018-08-20T10:08:17.000Z", "end": "2018-08-20T10:08:17.000Z"},
  "entity": {"host": "FYODOR-L", "user": "svcvnc", "actor": "FyodorMalteskesko"},
  "event_count": 1,
  "max_criticality": 2,
  "ioc": [],
  "observables": [],
  "evidence": {"event_ids": ["5c1f0d2e9a7b3c4d5e6f7a8b"],
               "sample": ["08/20/2018 10:08:17 AM\nLogName=Security\nEventCode=4720\n..."]},
  "scores": {},
  "group": {"event": "5c1f0d2e9a7b3c4d5e6f7a8b"}
}
```

`user` and `actor` answer different questions. *svcvnc* is the backdoor that was created;
*FyodorMalteskesko* is the compromised account the attacker used to create it.

## Tests

`tests/test_alert_schema.py` runs all three detectors on real BOTS events (Windows 4720 and Sysmon process
creation) and checks that:
- every alert passes `validate()`
- no two alerts share an ID
- `user` and `actor` are filled as above
- broken alerts are rejected (bad ATT&CK ID, unknown level, no host or IP, missing field)
- two alerts on the same host at the same second get different IDs
