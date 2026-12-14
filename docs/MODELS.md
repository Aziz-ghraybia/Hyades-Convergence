# AI models / detection signals: status

The benchmarking track (handoff of 2026-12-01) benchmarked seven signals. This page records
what was found when those results were checked, and what is now running on real BOTS v3 data.

## Status per signal

| Signal | Benchmark said | Checked | Now |
|---|---|---|---|
| Process behavior | F1 0.89 (synthetic) | **F1 0.22 on real BOTS Sysmon** | Rebuilt as `detection/process_model.py`, runs in the pipeline on Sysmon (below) |
| SigmaHQ process creation (rules pack) | not benchmarked | 0.34 recall, 0.47% FPR alone; with the model 0.95 recall | `detection/sigmahq_job.py`, 1,296 curated rules (below) |
| Authentication rules | F1 0.99 (synthetic) | Synthetic data is trivially separable (see below) | Brute force already covered by Sigma rules; spray / impossible travel to add as Sigma rules |
| UEBA (z-score) | F1 0.80 (synthetic) | Same synthetic-data issue; on BOTS the Windows logons hold almost no people | **Rebuilt as identity analytics on real BOTS cloud and VPN sign-ins: 7 of 8 attacker sources alerted, 2 of 53 others** (below). `detection/ueba.py`, in the pipeline |
| DeepLog | F1 0.43 (HDFS) | **Retrained on real BOTS Windows hosts: 5,168 of 5,176 detections are "key never seen", which a plain novelty rule matches with less noise** | Evaluated, **not deployed** (below). Tools in `tools/models/` |
| DomURLs_BERT | F1 0.96 (62 malicious test URLs) | Plausible but small (200 test URLs), fine-tuned model not kept, and our logs hold almost no URLs (Apache: paths; Sysmon: 4 host names) | **On DNS lookups**: new source (BOTS v3 `stream:dns`), frozen encoder + head trained on 8,992 labelled domains, threshold at 1% held-out false positives (below). `detection/domurls_job.py`, in the pipeline |
| Kitsune | "ready with caveat" | **Labels were wrong, not the model**: packets 70,000-100,000 marked attack are normal traffic | **Re-run on the full capture with per-packet labels: ROC AUC 0.99, 0.19% false alarms before the infection, first alert 137 packets after it** (below). **In the pipeline as the network gatekeeper**: forwards 0.17% of packets, alerts only on the infected camera |
| EMBER (ELF) | F1 0.97 | Sound: official model, official test set, ROC AUC 0.995 on 3,000 files; threshold picked on the same sample | Standalone (no files in the pipeline); report AUC and the fixed 0.5 threshold (below) |

### Why the synthetic results cannot be quoted
In the authentication generator every normal login is generated first and every attack is
appended afterwards (no time overlap), attackers use external ranges (203.0.x, 198.51.x) while
users only use 10.0.x, and no user ever travels normally. Thresholds were then grid-searched
on data from the same generator. UEBA and process data are built the same way. A rule cannot
fail on such data, so the F1 measures the generator. The process signal shows the size of
the gap: 0.89 synthetic, 0.22 on real data.

### Kitsune: the labels were wrong, the model works
The benchmark used the first 100,000 packets of the Kitsune Mirai capture and labelled everything from
packet 70,000 on as attack. That stretch is normal traffic:
- packet by packet, packets 0-100,000 look the same (about 36 destinations, the same talkers and ports,
  no Telnet at all), and the authors' own `example.py` fits its "normal" RMSE on packets 55,001-100,000;
- in the full capture (764,137 packets, the size of the official UCI dataset; the authors' repository
  ships it) the infection starts at packet **121,658**: a Telnet login from 192.168.2.107 to the IoT
  device 192.168.2.110 (Mirai spreads by default Telnet credentials); from packet 122,659 that device
  ARP-scans the network (about 14,500 requests per 20,000 packets) and Telnet-scans until the end.

So the old result (6.4% of "attack" vs 5.3% of benign flagged) measured normal-vs-normal. Re-scored with
the same model, the colleague's stretch 70,000-100,000 is flagged at 0.7-3.1%, the same as the packets
before it, and the real attack (packet 122,659 on) at 88%.

**Re-run** (`tools/models/kitsune/`): full capture converted to Kitsune's TSV with a standard-library
pcap reader (identical to tshark on all 100,000 rows compared); the authors' settings and protocol
(train on packets 0-55,000, threshold from packets 55,001-100,000, test once on 100,000-764,137).
Labels per packet, from the traffic: Telnet in either direction, ARP requests from the infected device
after the infection, and ARP replies addressed to it (569,571 attack packets, 85.8% of the test set;
the camera's ordinary traffic stays benign).

| | Real clustering (SciPy) | Contiguous fallback (old benchmark) |
|---|---:|---:|
| ROC AUC, per-packet labels | **0.990** | 0.984 |
| ROC AUC, "every packet after the infection" | 0.944 | 0.937 |
| At the 99.9th percentile of normal RMSE: recall / precision | 0.985 / 0.990 | 0.985 / 0.990 |
| False alarms on the 21,658 normal packets before the infection | **41 (0.19%)** | 40 |
| First alert | packet 121,795 (137 packets after the infection) | 121,738 |

- The SciPy fallback was not the problem: it costs 0.006 AUC.
- The false-positive rate over the whole test set (5.8%) is higher than before the infection (0.19%):
  during the ARP flood the other devices' packets also look unusual, because Kitsune's statistics are
  per host and channel and the network as a whole changes. Precision is high partly because 86% of
  the test set is attack; the AUC and the pre-infection false alarms do not depend on that.
- **In the pipeline as the network gatekeeper** (RUNBOOK section 17): `sim-sensor` streams every
  packet record to Kafka topic `packets`; `detection/kitsune_job.py` scores them live with the authors'
  code (vendored, unchanged: `detection/kitsune/`; scores identical to this evaluation on every packet
  checked) and decides what goes on. Normal packets stay at the sensor; anomalous packets (up to 500
  per device and 30 minutes) and one summary per device every 30 minutes go into `raw-logs` and through
  the whole pipeline (Fluent Bit, enrichment, `soc-enriched`). On the capture: **764,137 packets in,
  1,433 events forwarded (1,334 anomalous packets, 99 summaries): a 99.83% reduction** before the
  expensive stages. Every odd packet of the other devices is forwarded and searchable (e.g. all 19 Telnet
  packets of the infecting machine 192.168.2.107).
- Device verdict: a device alerts when at least 50 of its packets, and at least 10% of its traffic, are
  anomalous in a window. **2 alerts, both for the infected camera 192.168.2.110** (99% and 100% of its
  packets: ARP scan, Telnet scan), no other device (the most any other reached was 5%). Missed as an
  alert: the infecting machine (19 anomalous packets: forwarded, but below the alert rule). One incident,
  medium (single detector, no asset criticality), 566,130 events; its evidence is enriched events in
  `soc-enriched`. About 250 MB of RAM, 25-35 min.
- Saved state (`data/kitsune/`): the trained model and threshold (`--save-model`, reused with `--model`;
  a loaded model watches as many packets as it was trained and calibrated on before flagging, because
  its traffic statistics start empty; then its alerts are identical), and an outbox of what was forwarded
  and alerted (`--resend`, seconds).

Reproduce (about 18 minutes per run):
```bash
python3 tools/models/kitsune/pcap_to_tsv.py mirai.pcap mirai.tsv        # mirai.pcap from Kitsune-py's mirai.zip
python3 tools/models/kitsune/run_kitsune.py third_party/Kitsune-py mirai.tsv rmse.npy [--fallback]
python3 tools/models/kitsune/eval_kitsune.py mirai.tsv rmse.npy
```
Our numbers: `tools/models/kitsune/kitsune_eval.json`. Tests: `tests/test_kitsune_tools.py`.

### EMBER
Sound as benchmarked: the official EMBER2024 ELF LightGBM model on the official test set (random 3,000
files, half malicious), ROC AUC 0.995. One correction to how it is reported: the "recommended" threshold
was chosen as the best F1 on the same 3,000 files, so quote the AUC and the default 0.5 threshold
(F1 0.973, 3.9% false positives) rather than a tuned one. A re-run on the full test set needs the
`thrember` feature extractor (EMBER2024's GitHub, not on PyPI); it was not re-run here. Standalone: the
pipeline sees no files.

### DeepLog
Labels are per sequence window, with the session label copied onto every window. Most windows of
an anomalous session are normal, so recall looks low. DeepLog's own evaluation flags a session
when any of its windows is flagged; re-score that way before comparing.

## DomURLs on DNS lookups

### Why DNS, and why not the colleague's setup
DomURLs_BERT is published as an encoder only (no malicious/benign output). The benchmark fine-tuned all
of BERT for 2 epochs on 1,000 phishing/benign URLs; that model was not kept, and fine-tuning 110M
parameters does not fit beside the stack in the 1.3 GB WSL has free. Our sources also hold almost no
URLs: Apache logs have paths, Sysmon names 4 destination hosts. BOTS v3 has DNS lookups (`stream:dns`,
218k records, 5,132 names), so DNS became the input: the domain a client asked for, judged by name.

### Method
- **Input**: one lookup per client, name and minute (about 22,400 for 09:00-16:00), grouped by client IP
  and registrable domain (`ws014.coinhive.com` -> `coinhive.com`, Public Suffix List via tldextract).
- **Not scored**: the organisation's domain, names with no public suffix (`.localdomain`, AWS host names),
  reverse lookups, and `known_domains.txt.gz`: Chrome UX Report top 100k sites + Disconnect's advertising /
  analytics domains (84,083). These are scored by nothing; a name model alerting on them would be noise.
- **Model**: DomURLs_BERT frozen; a domain's vector is the mean of its last-layer token vectors; a
  logistic regression (standardised features, balanced classes) is the head.
- **Labels** (`detection/domurls/train_domains.csv`, rebuilt by `tools/models/domurls/build_lists.py`):
  benign 3,000 CrUX top-50k sites + 1,500 Disconnect ad/analytics domains (so ad networks' odd names are
  learnt as normal); malicious 4,500 active phishing domains (Phishing.Database) minus anything on CrUX or
  Disconnect (phishing hosted on big platforms). Disconnect's Cryptomining category is left out of both.
- **Threshold**: 80/20 split; the threshold is the lowest score keeping held-out false positives <= 1%;
  the saved head is refit on all labelled domains. None of the BOTS v3 domains discussed below is in
  the labels or the known list (a test checks this).

### What a name model can and cannot see
Baseline on the same labels and the same pipeline (`domurls_job.py --baseline`: character 2-5-gram
TF-IDF, 2,048 features, same head and threshold rule), measured on the BOTS v3 day (09:00-16:00, 22,413
lookups, 735 registrable domains: 400 known, 2 internal, 333 scored):
- held-out: ROC AUC 0.80; at the chosen threshold (0.9993) 0.9% false positives, 96% precision, 23%
  recall. Most phishing domains are hacked ordinary sites (`djbservices.com`) whose names look normal,
  so a name model catches the generated or deceptive-looking part only.
- BOTS day: 4 of 333 domains above the threshold, 5 alerts. `kw34h-lithi-owo.tk` (15:14) and
  `acrobatverify.com` (15:04, 3 lookups), both from 172.16.197.137, the host that also looked up
  `dereksing.top` (ranked 34th) and `platinum-casino.ru` (108th); `ageverify.co` (an age-verification
  service, benign); `secureserver.net` (GoDaddy hosting, benign, 2 clients). `coinhive.com` ranks 135th:
  a clean, well-formed name.

That is the expected split of work: names that look generated or deceptive are the model's; known-bad
services with ordinary names are the IOC feeds' and the threat-intel lookup's (`coinhive.com` is looked up
when it is an alert observable). DomURLs_BERT results (`--train` and `--dry-run` output): to be added from
the run on the project machine, next to these.

## Process behavior on real BOTS v3 Sysmon

### Data and labels
- Sysmon is the fifth replayed source (`sysmon`, machine `sim-endpoint`, 10.0.0.14).
- Evaluation data comes straight from the BOTS index files (no Splunk needed): Sysmon carries its own
  UTC time (`tools/eval/sysmon_from_journal.py`).
- Attack labels: every process descended from an encoded-PowerShell launch, following
  ProcessGuid -> ParentProcessGuid (`tools/eval/label_attack_tree.py`). Not hand-picked.
- Attack window 09:45-11:50 UTC: 1,764 process events, 64 attack. The chain: Edge
  (`browser_broker.exe`) -> PowerShell Empire stager (C2 https://45.77.53.176:443) on BSTOLL-L,
  ABUNGST-L, FYODOR-L -> UAC bypass via `fodhelper.exe` -> `net user /add svcvnc` + Administrators ->
  `schtasks /ru system` -> `hdoor.exe` scan -> `netsh advfirewall ... state off` -> `iexeplorer.exe`
  (Struts exploit against 192.168.9.30:8080).
- Held-out: 09:00-09:45 and 11:50-15:30 UTC, 1,852 process events, 1 attack (a download cradle).

### Results (per process event)

| | Precision | Recall | False-positive rate |
|---|---:|---:|---:|
| Benchmark rules, as written, attack window | 0.297 | 0.172 | 1.5% |
| Ported model, attack window * | 0.949 | 0.875 | 0.18% |
| Ported model, held-out ** | 1 of 1 attack event, 2 false positives | | 0.11% |

\* The indicators were chosen knowing this attack: this measures coverage, not generalisation.
\*\* After one fix informed by the held-out data: the masquerading indicator wrongly fired on
genuine System32 binaries with similar names (`dasHost.exe`, OpenSSH `ssh.exe`). Before that fix
the held-out FPR was 0.27%.

Alerts (per host, events within 30 min grouped): every attacked host gets a **high** alert.
The remaining false positives (Disk Cleanup's `DismHost.exe` and a Dropbox installer running from
temp folders) only reach **medium**, which does not escalate to an incident on its own.

Missed attack events: 5 `whoami`, 2 `netstat -an`, 1 `schtasks /Delete`. Discovery commands are
weight 1 by design: alone they would flood the queue.

### Indicators
Weights 1-3; an event is flagged at a total of 2 or more. Weight 3 or three distinct indicators make
an alert high. Each indicator is a standard published detection (public Sigma rules exist).

| Indicator | Weight | ATT&CK |
|---|---:|---|
| Office / browser spawns a shell or script host | 3 | T1204.002 |
| Shell spawned by an auto-elevating binary (fodhelper, eventvwr, ...) | 3 | T1548.002 |
| `net user ... /add` | 3 | T1136.001 |
| `net localgroup administrators ... /add` | 3 | T1098 |
| Firewall disabled with netsh | 3 | T1562.004 |
| Encoded PowerShell (`-enc` and variants) | 2 | T1059.001 |
| Auto-elevating binary launched from a shell | 2 | T1548.002 |
| `schtasks /create ... /ru system` | 2 | T1053.005 |
| Executable in a user-writable folder (Windows\Temp, AppData\Local\Temp, Public, Downloads) | 2 | T1204.002 |
| Known Windows binary name, or a near-miss name, outside system folders | 2 | T1036.005 |
| Hidden, non-interactive PowerShell | 1 | T1564.003 |
| Discovery command (whoami, netstat -a, systeminfo, nltest, net /domain) | 1 | T1033 |
| Executable seen on a single host, outside system folders (fleet-wide rarity) | 1 | T1204.002 |

### What it adds to the pipeline
- Encoded commands are decoded during enrichment (`process.command_line_decoded`); IPs, URLs and
  domains inside them go to `threat.extracted`, are matched against IOCs, and appear on the alert as
  `observables`, so `intel/lookup.py` checks them (the C2 IP 45.77.53.176, bit.ly in the held-out cradle).
- On FYODOR-L the model and two Windows Security rules (4720, 4732) bring independent evidence, so
  the incident stage merges them into one corroborated incident covering nine ATT&CK techniques.
- Incident priority now counts kill-chain breadth (+1 for 3 tactics, +2 for 4+): that incident is
  **critical** instead of medium. Single-stage stager incidents stay medium.

### Reproduce
```
D=~/datasets/botsv3_data_set/var/lib/splunk/botsv3/db
python3 tools/eval/sysmon_from_journal.py 2018-08-20T09:45:00Z 2018-08-20T11:50:00Z /tmp/attack.ndjson \
  $D/db_1534762138_1534758300_302/rawdata/journal.gz $D/db_1534766463_1534762020_305/rawdata/journal.gz \
  $D/db_1534778806_1534755613_316/rawdata/journal.gz $D/db_1534759200_1534759200_312/rawdata/journal.gz
python3 tools/eval/label_attack_tree.py /tmp/attack.ndjson /tmp/attack_guids.json
# same two steps for the held-out windows (09:00-09:45 and 11:50-15:30), then:
python3 tools/eval/eval_process_model.py . /tmp/attack.ndjson /tmp/attack_guids.json /tmp/holdout.ndjson /tmp/holdout_guids.json
```

Label update (with the DeepLog work): processes that connect to the attacker's C2 address are attack
roots too (`label_attack_tree.py --c2 45.77.53.176`). This adds the scheduled-task PowerShell started by
Task Scheduler at 10:11 (`-NonI -W hidden -c "IEX ..."`, 1,017 connections to the C2) and its 2 child
processes, which the encoded-PowerShell rule missed. With these labels the attack window has 66 attack
process events: the model is unchanged at 0.949 precision, recall 0.848 (56/66); the two new ones are
missed.

## UEBA on real BOTS v3 identity data

### Why not Windows logons
The BOTS laptops' Windows logons are almost all `SYSTEM` service logons (type 5); there are 4 user
logons in the whole day, and the attacker never logged on (Empire ran inside existing user sessions).
The identity side of the attack happened in the cloud, so UEBA works on the sources that record people
signing in and acting:

| Source (new in the pipeline) | Events | Fields used |
|---|---:|---|
| Azure AD sign-ins (`azure_signin`) | 220 | user, IP, country and coordinates, device, outcome |
| Office 365 activity (`o365`) | 1,071 | user, client IP, operation (logins, files, mail rules) |
| AWS CloudTrail (`aws_cloudtrail`) | 6,571 | IAM user, access key, IP, user agent, errors |
| AnyConnect VPN (existing `cisco_asa`) | 24 | user, public IP |
| SSH (existing `linux_auth`) | 46 | user, IP |

The same person lines up across sources by short name (`bgist@froth.ly` = VPN `bgist`).

### Ground truth (from the published scenario, not from the detector)
`tools/eval/ueba_ground_truth.json`, with sources:
- 104.207.83.63 (Hong Kong): bgist's stolen Microsoft 365 password, sign-in 09:51; the malicious `.lnk`
  was uploaded and shared from his OneDrive at 09:57-09:58 (the start of the laptop infections). The same
  IP then used fyodor's account (all-mailbox search).
- 199.66.91.253: logs in with klagerfield's expired account (BOTS question 301) and creates the BCC
  forwarding rule to `hyunki1984@naver.com` under fyodor.
- 35.153.154.221, 139.198.18.205, 209.107.196.112, 82.102.18.111: the leaked `web_admin` AWS key
  (CreateUser / CreateAccessKey attempts, 576 failed RunInstances).
- Probable: two GB IPs signing in as fyodor with the attacker's device fingerprint (MacOs Safari 11.1.2).

### Method
Events are scored in time order against what was seen before them, for that identity and for the
organisation (`detection/ueba.py` lists the signals and weights). No history means no "new ..." signal,
so the first sign-in of an identity never fires on novelty alone. IP -> country comes from the sign-ins
that carry geolocation (by IP, then /16), standing in for a GeoIP database. One identity from one IP
within 30 minutes forms an alert if an event scores 3 or more; an alerted user + IP pair keeps alerting
when it comes back. In incidents, an anomalous source that succeeded counts as compromise (+2).

### Results (full day 09:00-16:00, 6,666 identity events, 63 user + IP pairs)

| | Pairs | Alerted | Events |
|---|---:|---:|---:|
| Attacker sources | 8 | **7** | 790 |
| Probable attacker | 2 | 1 | 7 |
| Everything else | 53 | **2** | 5,869 |

13 alerts: 10 on attacker sources, 1 probable, 2 others (alert precision 0.85). 9 incidents: bgist from
HK, bgist + fyodor together from the same HK IP, fyodor + klagerfield from 199.66.91.253, fyodor from GB
(all critical, "account used successfully"); web_admin from three IPs (high, medium, medium).

- Missed: the very first use of the leaked key (35.153.154.221, 6 events: the identity has no history yet)
  and fyodor's second GB IP (GB already seen for him).
- False alerts: `jacobsmythe`, a service account (Splunk's Office 365 connector, "Python Requests") seen
  from the US and then Australia: critical. One failed sign-in for pcerf from France (OVH): not in the
  ground truth, may be a password guess. The service account is the classic UEBA false positive; the SOC
  answer is the analyst allowlist from ticket feedback (Part 4).
- In the pipeline the firewall and SSH logs cover only the attack window: 14 alerts (one more medium for
  bgist at his office IP, which does not become an incident), the same 9 incidents.

**Caveat, as for the process model: this is a development result.** BOTS has one day, so the rules
were designed and evaluated on the same data. The first version, with the same signals but without
these refinements, gave 30 alerts, 10 on attacker sources. The changes after seeing it are standard
practice, each with its reason:
impossible travel only between countries (city-level IP geolocation is noise) and only towards a country
new for the user (otherwise the real user returning after the attacker is flagged); several addresses
counted per /16 network (one AWS console session spreads over one provider's addresses); shared-IP
signal only on logins and only with one other identity (office and provider addresses are shared);
failures-then-success weight 3; a country for every IP (the VPN logins told the detector fyodor is in the
US before the attacker signed in).

Reproduce: `python3 tools/eval/eval_ueba.py identity_day.ndjson --incidents` (extract command in the
script header). Tests: `tests/test_ueba.py`.

## DeepLog on real BOTS v3 (evaluated, not deployed)

DeepLog (Du et al. 2017) learns which log key usually follows the last few keys and flags an event whose
key is not among its top-G predictions. Retrained here on the BOTS laptops, because the HDFS benchmark
says nothing about Windows hosts.

### Setup
- Data: the whole day of Sysmon and Windows Security from the BOTS index files (55,666 events, 8 laptops),
  sent through the real parsers and enrichment. Log key = `source:event code:process name`, e.g.
  `win:4688:powershell.exe`, `sysmon:3:chrome.exe` (448 keys seen in training).
- Enrichment improvement needed for this: Windows Security events now carry their process (`process.name`,
  `pid`, parent, command line for 4688; application for 5156/5157). Before, 0% of them had a process.
- Labels: the attack process tree (above, including the C2 roots); Windows events by matching process
  instances (4688-4689 per host and pid) to attack Sysmon processes; account changes about svcvnc. Process
  ids are reused, so matching by pid alone mislabelled later `backgroundTaskHost.exe` runs: fixed.
- Time split, no attack labels used for training or thresholds: train 09:00-09:45 and 13:00-16:00 (benign
  only, 26,949 events); validation 12:00-13:00 (normal, picks G); test 09:45-12:00 (27,217 events, 5,176
  attack; 3,907 of those are the Empire beacon `sysmon:3:powershell.exe`).

### Three designs

| Sequence | Test result at the threshold picked on validation |
|---|---|
| Per host (all of a laptop's events in order) | G=30: recall 1.00, but **9.5% of benign events flagged** (2,090) |
| Per process (DeepLog's "per task" sessions) | G=30: every attack process, but **15% of benign processes flagged** (851): a new process's first key is a guess among 448 |
| Per process, program name as context, predict only the actions | G=3: 2.4% of normal processes flagged, **13 of 137** attack processes; G=5: 1 of 137 |

### Why it does not work here
1. **The LSTM adds almost nothing over novelty.** Per-host model, test window: 5,168 of 5,176 attack events
   are flagged only because their key never occurred in training; the LSTM's ranking flags 6 more and 933
   benign events. As alerts (per host and 10 minutes, at least K distinct flagged keys):

   | | K | Normal hour (8 buckets) | Attack buckets (26) | Benign buckets in attack window (78) |
   |---|---:|---:|---:|---:|
   | Novelty rule (key never seen) | 1 | 0 | 26 | 36 |
   | Novelty rule | 5 | 0 | 11 | 17 |
   | DeepLog, G=60 | 5 | 1 | 26 | 35 |
   | DeepLog, G=60 | 12 | 0 | 20 | 13 |

2. **What it learns is order, and the attack is in content.** Attack processes start, connect, write and
   exit like normal ones. What separates them is which program, launched by what, talking to where:
   exactly what the process model and SigmaHQ read. Predicting actions from the program (design 3) gives
   low noise and no detection.
3. **New is not malicious.** Used to score existing alerts (distinct never-seen keys around the alert),
   the BGIST-L Dropbox false positive scores highest (44-54) and the real BSTOLL-L attack alerts lowest
   (4-7). As a scorer it would push the false incident up.
4. **Normal data is thin and shifts.** Sysmon network events: 16 in the normal periods, 5,056 in the
   attack window. A day of telemetry is not enough to learn a laptop's normal sequences.

Decision: DeepLog stays an evaluated model, not a pipeline detector. A full design was tried, measured
on held-out time and turned down for the reasons above. "Never seen on this host" is a cheap signal worth
keeping in mind for UEBA (first-time process or logon per host and user).

### Reproduce
```bash
python3 tools/bots/extract_from_journal.py --start 2018-08-20T00:00:00Z --end 2018-08-21T00:00:00Z \
    --only sysmon windows_security --out day.ndjson
python3 tools/eval/label_attack_tree.py day.ndjson attack_guids.json --c2 45.77.53.176
python3 tools/models/deeplog_dataset.py day.ndjson attack_guids.json dataset.ndjson
pip install torch                                                  # training only
python3 tools/models/train_deeplog.py dataset.ndjson host.npz --group host        # design 1
python3 tools/models/train_deeplog.py dataset.ndjson session.npz --group session  # design 2
python3 tools/models/deeplog_process_context.py dataset.ndjson                    # design 3
python3 tools/models/deeplog_vs_novelty.py dataset.ndjson host.npz                # table above
```
About 20 seconds per training run on 2 CPU cores. `tests/test_deeplog.py` checks the numpy LSTM.

## SigmaHQ (from the team's rules pack) on real BOTS Sysmon

The rules pack holds 1,364 SigmaHQ-style Windows process-creation rules. They run as a third signal
on Sysmon (`detection/sigmahq_job.py`), next to the Windows Security rules and the process model.

**Evaluated in Python, not converted to OpenSearch queries** (`detection/sigma_inmem.py`): Sigma
matching is case-insensitive and attack command lines are 10-18 KB; Lucene keyword fields are
case-sensitive and stop indexing long values, so converted queries would silently miss exactly
those events. pySigma parses each rule; its condition tree is evaluated on the original Sysmon
field names (`winlog.event_data`, kept by enrichment). All 1,364 rules are supported (windash,
field references, regex, keywords...).

**Selection without attack labels** (`tools/eval/select_sigmahq.py`, `detection/sigmahq/SELECTION.md`):
SigmaHQ folders only (one license, DRL 1.1), process creation, not deprecated, level medium or above,
and fewer than 3 matches on the benign baseline 09:00-09:45. Result: **1,296 rules**; one dropped as
noisy ("Recon Command Output Piped To Findstr.EXE", 5 baseline matches; it also caused 12 of the 13
false positives in the afternoon, which confirms the choice).

**Before selection, all 1,332 evaluable rules** (attack window): 23 fired, 23 of 64 attack events,
30 benign events hit.

**Curated set, per process event:**

| | Precision | Recall | False-positive rate |
|---|---:|---:|---:|
| Attack window: SigmaHQ | 0.733 | 0.344 | 0.47% |
| Attack window: process model | 0.949 | 0.875 | 0.18% |
| Attack window: **either** | 0.847 | **0.953** | 0.65% |
| Afternoon (untouched): SigmaHQ | 1.000 (1 of 1) | 1.000 | 0.00% |

- 17 attack events are seen by both signals, 5 only by SigmaHQ (named Empire / UAC detections the
  model scored too low), 39 only by the model (the attacker's own tools, which no public rule knows).
- SigmaHQ alerts name the attack: "HackTool - Empire PowerShell UAC Bypass" (critical) on FYODOR-L,
  "HackTool - Empire PowerShell Launch Parameters" on each stager.
- Its false positives: "Regsvr32 Execution From Potential Suspicious Location" (6, a Dropbox install on BGIST-L).

**Incidents with all three signals** (attack window): FYODOR-L critical (score 7, corroborated by
Windows rules, the process model and SigmaHQ, 18 techniques); BSTOLL-L x2 and ABUNGST-L medium (model
and SigmaHQ fire on the *same* event, so not counted as corroboration); **one false incident**:
BGIST-L medium, two independent medium signals on a Dropbox installer chain. Left as is on purpose:
silencing it knowing the answer would be tuning to the test. The SOC answer is an analyst allowlist
fed by "false positive" feedback on tickets (Part 4).

Reproduce: `python3 tools/eval/eval_sigmahq.py . attack.ndjson attack_guids.json afternoon.ndjson afternoon_guids.json`

## Next
1. Password spray and success-after-failure for SSH as Sigma rules (impossible travel is in UEBA).
2. Link incidents that share a user (fyodor's identity incident and FYODOR-L's endpoint incident).
3. A GeoIP feed (DB-IP Lite, CC BY 4.0) in `sync_feeds.py`, replacing the country table learned from sign-ins.
4. EMBER on the full ELF test set with a threshold fixed in advance.
