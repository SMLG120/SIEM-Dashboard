# Phase 2 verification on a live Compose stack

**Date:** 2026-12-12 · **Code:** `feat/v3-consumer-lag` (`a27fe4b`, all of Phase 2), plus the fix on `fix/v3-streams-leave-group`
**Stack:** `docker-compose.yml` as project `siem-v3-verify` (own volumes and network, host ports 2xxxx), on Docker Desktop (10 CPUs, 7.75 GiB). Infrastructure, gateway and all backend services; frontend, Prometheus and Grafana not started. Fresh databases, so every Flyway migration ran from scratch.
**Not covered:** load, the Oracle A1 (ARM64) host, multiple replicas of a service, the frontend.

| Check | How | Result |
|---|---|---|
| Startup | `up -d`, wait for health | 15/15 containers healthy in ~30 s; alert V3, incident V3, audit V2/V3 migrations applied |
| ADR-007 control | 5 `LOGIN_FAILURE` from one IP via the API | Exactly 1 SIEM-1008 alert |
| ADR-007 restart | 3 failures, restart detection-service, 2 failures | Exactly 1 alert; "Finished restoring" in the log. **Finding below** |
| Memory | `docker stats` after the checks | detection 303 MiB of 448 MiB (68%), in line with the other services. OpenSearch 947 MiB of 1 GiB (92%, pre-existing) |
| ADR-008 | Stop Kafka, acknowledge an alert, start Kafka | Request: HTTP 200 in 0.08 s. Message pending in `siem_alert_outbox` while down; delivered ~9 s after Kafka returned; exactly one `ALERT_ACKNOWLEDGED` in the audit log |
| ADR-009 | `GET /api/audit/verify`; then edit a row in PostgreSQL with the trigger disabled | Valid (5 entries, 3 chains); analyst gets 403. After the edit: invalid at `siem.audit-2` seq 2, entry 5, "entry content does not match its hash" |
| ADR-010 broken record | Alert without `ruleId` written straight to `siem.alerts` | Dead-lettered by alert, incident and search in the same second (no retries), `siem-dlt-reason: … ruleId is required`; not stored, no incident |
| ADR-010 newer version | Event with `schemaVersion` 9 written to `siem.events` | Accepted; `siem_kafka_newer_schema_records_total` = 1 in detection, search and threat-intel; one warning logged |
| Lag metrics | `/actuator/prometheus` inside the containers | `siem_kafka_consumer_lag` for `detection-service` and `detection-correlation` (Streams), all 0 at rest |

## Finding: correlation stalled ~45 s after every detection restart (fixed)

After `docker compose restart detection-service`, the container was healthy in 8 s but the Kafka Streams correlation stage stayed in `REBALANCING` for ~40 s. Kafka Streams does not leave its consumer group on shutdown by default, so the broker waited for the old member's `session.timeout.ms` (45 s) before reassigning its partitions. Threshold and sequence alerts were delayed by that much (not lost).

Fix: `factory.setLeaveGroupOnClose(true)` in `CorrelationTopology`. Measured on the same stack: correlation back in `RUNNING` **47 s → 6–7 s** after a restart (including JVM start). The mid-attack restart still gives exactly one alert, now ~2 s after the fifth failure.

## Notes for operators

- A record that breaks a contract on a topic with several consumer groups lands in `<topic>.DLT` once per group (3 copies for `siem.alerts`). Re-publishing one copy to the source topic re-delivers it to every group.
- The container health check turns healthy before the Streams stage is `RUNNING`: the `correlation` health indicator counts `REBALANCING` as up on purpose, so a normal rebalance doesn't get the instance restarted. Health details are not exposed, so watch the log line `Correlation stage X -> Y` (or `siem_kafka_consumer_lag{group="detection-correlation"}`) to see when correlation is processing again.

# Phase 1 verification on the same stack

**Date:** 2026-12-12 · **Code:** `feat/v3-phase1` · Same `siem-v3-verify` project and volumes as above, so the V4 migrations ran as an **upgrade** over Phase 2 data, not on an empty database. alert-service ran with `LOGGING_STRUCTURED_FORMAT_CONSOLE=ecs` to check JSON logs; the others used the default text format.

| Check | How | Result |
|---|---|---|
| Upgrade | Rebuild the 9 Spring images, `up -d` on the existing volumes | 15/15 healthy; `correlation_id` added to all three outbox tables |
| F4 trace | 5 `LOGIN_FAILURE` through the gateway, all with `X-Correlation-Id: phase1-trace-180013` | ID echoed on every response. Found on all 5 `siem.events` records, the `siem.alerts`, `siem.audit` and `siem.incidents` records they caused, and in the event, alert and incident outbox rows. In the logs: detection's Streams "Rule SIEM-1008 fired" line, alert-service's "Stored alert" (as the `correlationId` field of the ECS JSON line) and incident-service's "Created incident". Gateway and ingestion log nothing per request at INFO, so they show no line |
| F5 | Unknown incident, unknown alert, malformed JSON, unknown route, request to a stopped search-service | All `application/problem+json` with `correlationId`; incident's 404 keeps "Incident not found" (it was Boot's legacy shape before); stopped service → **503** with no cause in the body; the gateway's warning names the correlation ID |
| F13 | `docker compose stop` each Spring service | All 9 exit 143 (SIGTERM, clean) in 0.3–2.5 s; before, api-gateway exited 137 (SIGKILL) on every stop |
| F14 | — | Covered by tests and a search for callers; no live check needed |
| F8 | — | Measured in the benchmark (see AUDIT.md F8), not on this stack |

**Not covered:** load through the full stack, the Oracle A1 host, WebFlux MDC in the gateway (its own log lines show `[]`; the one error log names the ID explicitly).

# Phase 4 verification on the same stack

**Date:** 2026-12-13 · **Code:** `feat/v3-phase4` · Same `siem-v3-verify` project, with Prometheus, Grafana, Alertmanager and Mailpit started. Alert e-mail pointed at Mailpit (`SIEM_SMTP_SMARTHOST=mailpit:1025`).

| Check | How | Result |
|---|---|---|
| Rules load | Prometheus `/api/v1/rules` | 3 groups, 24 rules, all health `ok`; 9/9 targets up; ~5,100 series |
| SLO inputs | Gateway traffic as an analyst (300 reads, 5 events, 3 requests to a stopped search-service) | `http_server_requests_seconds_bucket` present (224 series), gateway error and latency ratios computed, detection freshness p95 0.49 s from buckets |
| Dashboards | Grafana API, plus every panel query run against Prometheus | 5 dashboards provisioned on datasource uid `Prometheus`; 0 query errors |
| Dead letter → alert | Alert without `ruleId` written to `siem.alerts` | `siem_kafka_dead_lettered_total` = 1 in alert, incident and search; `SiemRecordsDeadLettered` firing for all three |
| Page by e-mail | `docker compose stop auth-service`, then start | "[SIEM PAGE] SiemTargetDown · auth-service (firing)" in Mailpit after 161 s; "(resolved)" 5 min after restart |
| Backup | `backup.sh` | 500 MB database (1.2 M rows) → 35 MB in 4–7 s |
| Restore drill | `restore-test.sh` | Restored in 15 s; 19 tables and 1,210,235 rows identical to live; 21 migrations successful; audit tables identical by content digest |
| Drill catches damage | Bytes overwritten in a dump; then the same with checksums regenerated | Fails at checksums; then fails at `pg_restore` ("incorrect data check") |
| Retention | Decoy directories older than 14 days | Only the script's own expired backup and stale `.partial` were deleted |
| Timers | `systemd-analyze verify` on Ubuntu 24.04 | Units valid; next runs 03:30 UTC daily, Sunday 04:30 UTC |

**Found and fixed during this check:**
- **The dead-letter alert missed the first dead letter of a topic.** The counter appears already at 1, and `increase()` needs an earlier sample.
- **The fix then sent stale tickets after a gap in Prometheus's data** (the host was asleep). The rule now also requires that the target was already being scraped 15 minutes earlier.
- **ingestion-service's lag check never reported success:** it has no consumer groups, which now counts as a successful check.
- **The quantile series disappeared** once the detection timer had buckets. The buckets moved to a separate timer.
- **Restore drill:** it raced the Postgres image's temporary init server (roles silently missing) and ignored a checksum failure under `set -e`.

**OpenTelemetry prototype (ADR-011):**
- Measured with and without the agent on this stack; results are in ADR-011.
- Afterwards the 9 services were recreated without the agent, and the collector and Jaeger removed (agent absent from `JAVA_TOOL_OPTIONS`, 15/15 healthy).

**Not covered:**
- Delivery through a real SMTP provider.
- The timers running on the Oracle host. That needs the one-time `enable-linger` step and a deploy.
- A full restore into the live stack. The drill restores beside it, never over it.

# Phase 5 verification on the same stack

**Date:** 2026-12-13/14 · **Code:** `feat/v3-phase5` · Same `siem-v3-verify` project and volumes (about 1 M events), so the Phase 5 migrations (ingestion V5, alert V6) ran as an **upgrade**.

| Feature | How | Result |
|---|---|---|
| ATT&CK coverage | `GET /api/detection/mitre/coverage`, `/api/alerts/mitre` | 20 of 259 technique cells covered, 0 catalogue problems; 42 KB in 30 ms; `days=0` → 400 |
| Forensic timeline | IP, user and host subjects; `EXPLAIN ANALYZE` | `ip=10.70.147.101`: 5 events, 1 alert, 1 history entry. Index bitmap-OR over source and destination IP in 0.43 ms (alerts 0.57 ms); busiest IP over 90 days 54 ms through the gateway |
| Rule playground | SIEM-1008 replayed over 5,000 real events, then a draft with `count=3` | 13 alerts, 3.2 s cold / 0.25 s warm. Against the stored alerts: 11 identical IDs; 2 with identical evidence but a different trigger event (live detection fires on the 5th *arriving* hit, replay on the 5th by timestamp). 5,000 events = 1.56 MB; 6,000 → 413 at the gateway |
| Attack graph | A planted path 203.0.113.77 → 10.20.0.5 → 10.20.0.9:445, then a hub user | Exact edge counts in 15–20 ms; hub `user19` (2,081 events) stops at the 400-edge cap with `truncated` in 0.19 s |
| Geo map | No database; then MaxMind's test database copied in | Without it: every public IP `UNAVAILABLE`, page says so. Test database picked up 50 s after install and its removal 62 s later, no restart; London ±10 km, private IPs `INTERNAL`. **A real GeoLite2 download was not tested** (no licence key) |
| UEBA | 30 days of office-hours history for two users (600 simulated rows), then 12 failed logins and a success from a new IP at 01:00 UTC through the API | The changed user scores 85: new IP 25 + new event type 20 + rare hours 15 + failure spike 25 (z = 12.0). The unchanged user 0; 3 users without a baseline get a note, not a score. First ranking 6.2–7.6 s for 486 active users, cached 0.04 s |
| AI assistant, off | No `ANTHROPIC_API_KEY` | Status `enabled: false`; ask → 503 with the reason; viewer ask → 403; other endpoints unchanged |
| AI assistant, loop | alert-service pointed at a stub of the Messages API on the verification network (dummy key) | 200 in 1.5 s through the gateway; 3 tools on the real data (0.6–3 ms per query, worst case); both real citations verified, the invented one flagged; audit entry `ASSISTANT_QUERY` in a valid chain, with the request's correlation ID. Request carried the fallback beta, `fallbacks: "default"`, cache markers and effort `medium` |

**Found and fixed during this check:**
- **The gateway kept a recreated service's old IP for about 2 minutes** (503 "connection refused" while the service was healthy at a new address). Reactor Netty's resolver now caches for at most 5 s; reproduced with another container squatting the old IP, and the gateway recovered 0 s after the service was healthy.
- **Replay returned 403:** the gateway denies unlisted routes and `/api/rules/replay` was missing.
- **The attack graph doubled counts at 2 hops** (rows merged twice across hops).
- **The geo database mount landed on the wrong service** (a text match hit the gateway's `depends_on`); caught because the container had no `/data/geoip`.
- **UEBA flagged 487 of 491 users for a "new IP"**: the synthetic users each use about 2,000 IPs. New IPs and hosts now count only for users whose history used at most 5.
- **UEBA took ingestion-service to 439 of 448 MiB**: one query returned 364k rows into the heap. Split in two, 254 → 261 MiB.
- **UEBA tests failed in a non-UTC time zone**; Surefire now runs tests in UTC, like the containers.

**Not covered:**
- A real Anthropic API call: answer quality, prompt-cache hit rates and the refusal fallback in practice.
- A real GeoLite2 download.
- UEBA on real (not synthetic) user behaviour. Its thresholds are documented starting points, not tuned values.
- The audit chain `siem.audit-2` is still invalid: that is the row deliberately edited in the Phase 2 check.
