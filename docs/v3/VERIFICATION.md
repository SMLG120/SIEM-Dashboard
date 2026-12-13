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
