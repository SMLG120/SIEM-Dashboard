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
