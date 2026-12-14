# Troubleshooting (problems we actually hit)

**Records "dropping" with no errors, nothing in OpenSearch.** Fluent Bit's Kafka
input (`Format json`) nests the message under `payload`, so `$sourcetype` never matches.
Fixed with a `nest` filter (`Operation lift`, `Nested_under payload`) before `rewrite_tag`.
To see a record's real shape, add a temporary `stdout` output with `Match *`.

**`index_not_found_exception` on `soc-events`, Fluent Bit logs `Unknown topic or partition`.**
Fluent Bit subscribed before `raw-logs` existed (Redpanda creates topics lazily) and never
recovered. Fixed by the `topic-init` service. After changing compose or configs use
`docker compose down -v && docker compose up -d --build`, not `restart`.

**`'Match' may cause infinite loop` warning.** Accurate: a `Match *` rewrite_tag filter
re-inspects its own output. The input has `Tag raw` and the filter uses `Match raw`.

**`KafkaTimeoutError: Failed to update metadata` from the host.** The broker advertised
`redpanda:9092`, which only resolves inside Docker. Host scripts must use `localhost:19092`
(the `OUTSIDE` listener).

**Windows lines indexed without fields.** Some Security events carry extra `User=`, `Sid=`
and `SidType=` lines (e.g. VSSAudit). The `windows_security` parser makes them optional.
Find unparsed lines with the "missing field" counts in `docs/COMMANDS.md`.

**Extractor `401 Unauthorized`.** Wrong Splunk password (check `.env`, or
`docker exec splunk-bots printenv SPLUNK_PASSWORD`). Splunk locks the account for a few minutes
after repeated failures.

**Extractor `cisco_asa` reaches the cap.** The warning means the end of the window was cut.
Raise `--cap` or shorten the window.

**Count does not change after replay.** Check `data/events.ndjson` exists, then run one
replay without `-d` and with `--limit 5` to see the error.

**Host RAM at 95%.** WSL2 caches files and keeps the memory. Stop Splunk after extracting,
free the cache, and set limits in `C:\Users\<you>\.wslconfig` (see `docs/COMMANDS.md`).

**Extracted file has no 4720/4732, Windows rules give 0 alerts.** The window was given in the
wrong timezone. A file covering 13:45–15:18 UTC (a 4-hour shift) misses the whole attack chain.
The extractor now prints the attack markers and warns when they are 0. Times are UTC, with `Z`;
Splunk's web UI shows local time.

**`soc-enriched` has twice as many documents as `soc-events`.** Happened before events had an
`event_id`: the live worker and `backfill.py` used different document ids. Fixed (both use the
replay's `event_id`). For an index built before the fix: `docker compose down -v`, then replay.

**An incident marked "corroborated" by two rules that saw the same events.** Happened when the
IOC list held IPs copied from this dataset's own SSH failures. Fixed twice: those IOCs were
removed, and the incident stage only counts a rule as corroborating if it brings events the
other rules do not already cover.

**`sync_feeds.py` prints FAILED for a source.** The previous snapshot of that source is kept and
the others still update; `enrichment/data/feeds/manifest.json` has the error. abuse.ch may
require a free Auth-Key (`ABUSECH_AUTH_KEY`); some networks block a host.

**`lookup.py` says `quota_exhausted`.** The free limit for that provider was reached; it is
counted from `intel-audit`, so it holds across runs. Answers already cached are still used.
GreyNoise Community allows only 50 lookups a week.

**Alerts lost their `intel` field.** `engine.py` rewrites alerts. Run `lookup.py` again after it;
answers come from the cache, no new requests.
