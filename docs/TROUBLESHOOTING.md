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
