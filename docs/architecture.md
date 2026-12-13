# Architecture

The platform is a set of event-driven Spring Boot services behind a single gateway:

1. Events enter over HTTP and are written to PostgreSQL together with an outbox row in one transaction.
2. A relay publishes the outbox to Kafka.
3. A rules engine turns events into alerts that carry evidence.
4. Alerts are triaged and correlated into incidents.

Every security-relevant change ends up in an append-only audit log. Other stores:

- **PostgreSQL** holds durable state.
- **OpenSearch** serves search.
- **Redis** backs gateway rate limiting.
- **Keycloak** issues the OIDC tokens that every service validates.

## Vertical slice

```text
 POST /api/events ──► ingestion ──► siem_event + outbox (1 tx) ──► relay ──► Kafka siem.events
                                                                              │
          ┌──────────────────────────────┬───────────────────────────────────┼─────────────────┐
          ▼                              ▼                                   ▼                 ▼
  detection (rules engine)        threat-intel                         search            (DLT on poison
  SINGLE / THRESHOLD / SEQUENCE   indicator match ─► siem_sighting      OpenSearch        records)
  evidence + ATT&CK + version
          │
          ▼  Kafka siem.alerts (alert id = hash(rule, event|group))
   ┌──────┴───────────────┐
   ▼                      ▼
 alert-service          incident-service
 siem_alert (+history)  correlate by source IP (advisory lock), siem_incident_alert links
 triage workflow        lifecycle + timeline
   │                      │
   ▼ siem.audit           ▼ siem.incidents (one record per timeline entry)
   └──────────► audit-service ◄── siem.rules (rule changes, compacted)
                siem_audit_log (append-only)

 React console ──► gateway (OIDC, RBAC, rate limit, size limit, correlation id) ──► services
```

## Services

| Service | Owns | Consumes | Produces |
|---|---|---|---|
| api-gateway | routing, edge RBAC, rate limiting, request-size limit, `X-Correlation-Id` | — | — |
| ingestion | `siem_event`, `siem_outbox` | — | `siem.events` (via outbox relay) |
| detection | rule catalogue (JSON + runtime changes) | `siem.events`, `siem.rules` | `siem.alerts`, `siem.rules` |
| alert | `siem_alert`, `siem_alert_note`, `siem_alert_history`, `siem_alert_outbox` | `siem.alerts` | `siem.audit` (via outbox relay) |
| incident | `siem_incident`, `siem_incident_alert`, `siem_incident_outbox` | `siem.alerts` | `siem.incidents` (via outbox relay) |
| search | OpenSearch indices `siem-events`, `siem-alerts` | `siem.events`, `siem.alerts` | — |
| threat-intelligence | `siem_indicator`, `siem_sighting` | `siem.events` | — |
| audit | `siem_audit_log`, `siem_audit_chain_head`, `siem_audit_chain_start` | `siem.rules`, `siem.audit`, `siem.incidents` | — |
| auth | Keycloak integration facade | — | — |

Each service applies its own Flyway migrations with a separate history table (`flyway_history_<service>`) in the shared `siem` database. In production it connects as the non-superuser `siem_service` role.

## Delivery guarantees

- **Ingestion → Kafka:** transactional outbox. An accepted event is never lost, even if Kafka is down when it arrives.
- **Consumers:** at-least-once. Every write is idempotent, so redelivery is safe:
  - Deterministic alert IDs.
  - `ON CONFLICT DO NOTHING` inserts.
  - Sightings are unique per (indicator, event, field).
  - Audit rows are unique per (topic, partition, offset).
- **Poison records:** a record that can never succeed goes to `<topic>.DLT`. Unparseable records and records that break their contract go there immediately; other failures go after the shared error handler's retries (about 15 s). It does not block the partition. The root cause is in the `siem-dlt-reason` header.
- **Message contracts (ADR-010):** every consumer deserializes through `ContractValidatingJsonDeserializer`. `SecurityEvent`, `SiemAlert` and `RuleChange` state the fields their consumers depend on and their `schemaVersion`; audit-service checks the version of the raw-JSON envelopes on `siem.audit`, `siem.incidents` and `siem.rules` the same way. Fields are only ever added. A record with no version reads as v1, a version below 1 or a missing required field is rejected, and a *newer* version is accepted (the consumer reads the fields it knows) and counted in `siem_kafka_newer_schema_records_total{topic,type}`. So deploy consumers before producers when a version changes. There is no schema registry: every producer and consumer is built from this repository, so a mismatch fails at compile time or in these checks.
- **Workflow writes:** alert and incident transitions run in one database transaction with a `SELECT … FOR UPDATE` on the row. History and timeline entries commit with the change, and so do their `siem.audit` / `siem.incidents` messages: they are written to the service's outbox table in the same transaction and published by a relay (ADR-008), so a Kafka outage delays the audit copy instead of losing it. Each message carries a `siem-message-id` header; audit-service stores it under a unique index, so a relay retry is not recorded twice.

## Detection engine

See [detection-rules.md](detection-rules.md). In summary:

- Rules are `SINGLE`, `THRESHOLD` (count, distinct, sum or periodicity) or `SEQUENCE`.
- Detection runs in two stages, so threshold and sequence rules give the same answer with any number of instances and across restarts ([ADR-007](v3/ARCHITECTURE_DECISIONS.md)):
  1. **Stage 1 (stateless, `EventConsumer`):** consumes `siem.events`. SINGLE matches become alerts directly. A match for a stateful rule becomes a *hit* on `siem.detection.hits`, keyed `ruleId|groupKey`.
  2. **Stage 2 (stateful, `CorrelationTopology`, Kafka Streams):** all hits of one group share a key, so they land on one partition and therefore on one instance. Group state sits in an in-memory store backed by a compacted changelog topic, which restores it after a restart or rebalance.
- Parallelism of stage 2 is capped by the partition count of `siem.detection.hits` (6 by default, `siem.detection.hits-partitions`).
- Correlation state is bounded: 1,000 events per group, and a group is deleted once its window and suppression have passed (plus a 1 h late-event grace).
- Rule changes:
  1. The detection service publishes the change to the compacted `siem.rules` topic.
  2. Each instance applies it.
  3. Each instance replays the topic from offset 0 on startup, de-duplicated by change ID.

## Edge protection (gateway)

- **Rate limiting:** a Redis token bucket per authenticated user, with a shared `anonymous` bucket.
  - Defaults: 20 req/s, burst 40.
  - Configured by `SIEM_RATE_LIMIT_REPLENISH` / `SIEM_RATE_LIMIT_BURST`.
- **Request bodies:** above 2 MB they are rejected with `413` (`SIEM_MAX_REQUEST_SIZE`). Each service enforces the same limit again with a servlet filter.
- **Correlation IDs:** `X-Correlation-Id` is accepted if it matches `[A-Za-z0-9._-]{8,64}`; otherwise the gateway generates one. It is echoed on every response, including errors. Services put it in the logging context (MDC), so it appears on every log line written for the request, and copy it into the `siem-correlation-id` header of every Kafka record they send; consumers restore it, so one ID follows a request from the HTTP call through Kafka to the alert, incident and audit entry (F4). Outbox rows store it, because the relay sends later from another thread.
- **Actuator:** only `health`, `info` and `prometheus` are exposed. Everything else under `/actuator` is denied.

## Data stores

- **PostgreSQL 16:** system of record. Event attributes and alert evidence/ATT&CK are stored as JSON columns. `siem_alert_history` and `siem_audit_log` reject `UPDATE`/`DELETE` through triggers.
- **Kafka (KRaft, single broker locally):**
  - `siem.events`, `siem.alerts`, `siem.incidents`, `siem.audit`, `siem.rules` (compacted, infinite retention).
  - `*.DLT` topics, with 14-day retention.
- **OpenSearch:** explicit mappings (`dynamic: false`, text + keyword). Queries use `simple_query_string`, so user input cannot run scripts or regex. `SIEM_SEARCH_STORAGE=memory` swaps in a bounded in-memory index.
- **Redis:** gateway rate-limit buckets.
- **Prometheus/Grafana:** every service exposes `/actuator/prometheus`. Detection adds per-rule alert counters and a latency timer (`siem_detection_latency`). Threat intel adds `siem_threat_intel_sightings_total`.
- **Consumer lag:** every service with Kafka consumers publishes `siem_kafka_consumer_lag{group,topic,partition}` (latest offset − committed offset, the number `kafka-consumer-groups --describe` shows), measured every 30 s through its own admin connection, so no exporter container is needed. It counts committed progress, so a stuck or retrying listener shows rising lag. Detection also reports its Kafka Streams group (`detection-correlation`). `siem_kafka_consumer_lag_last_success_timestamp_seconds` shows whether the numbers are fresh. With several replicas each reports the same group, so use `max by (group, topic, partition)`. A partition appears once its group has committed there; when a service is down its series disappear and `up == 0` is the signal.

## Known limits

- Correlation is at-least-once: after a crash, hits since the last commit are reprocessed, and the group's event-ID set makes that harmless. Raising the `siem.detection.hits` partition count re-maps groups to partitions, so do it with detection stopped.
- The append-only triggers stop the application from changing history, but not the table owner, who can disable them. On top of that, the audit log is **hash-chained** (ADR-009): each entry stores the SHA-256 of its content plus the previous entry's hash, in one chain per source topic-partition, with the latest link kept in `siem_audit_chain_head`. `GET /api/audit/verify` recomputes every chain and reports the first edited, deleted or inserted entry. This is tamper-*evident*, not tamper-proof: someone with database write access can rebuild a whole chain and its head. Detecting that needs the head hashes (returned by `/verify`) recorded outside the database, e.g. in WORM storage; that is not built yet. Entries written before the chain migration are reported as legacy and cannot be verified.
- Kafka uses PLAINTEXT, and OpenSearch runs without its security plugin. Both are reachable only on the private Compose network (see [threat-model.md](threat-model.md)).
