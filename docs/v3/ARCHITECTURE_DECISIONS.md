# Architecture Decision Records

An ADR records **one decision**: its context, the options considered and the trade-off accepted. Writing these down keeps the reasons for each choice from being forgotten.

**Status meanings:**
- **Accepted:** already implemented in the code (v1/v2).
- **Proposed:** a V3 recommendation that needs your approval before implementation.
- **Rejected:** considered and declined, with the reason.

| # | Decision | Status |
|---|---|---|
| 001 | Event-driven microservices over Kafka | Accepted |
| 002 | Transactional outbox for ingestion | Accepted |
| 003 | At-least-once consumers with idempotent writes | Accepted |
| 004 | Keycloak (OIDC) with JWT validation in every service | Accepted |
| 005 | One PostgreSQL database, table ownership per service | Accepted |
| 006 | Single-VM Docker Compose with Caddy as the production target | Accepted |
| 007 | Two-stage, partition-keyed detection with Kafka Streams state | Accepted (implemented) |
| 008 | Reuse the outbox for audit-relevant events | Accepted (implemented) |
| 009 | Hash-chained audit log | Accepted (implemented) |
| 010 | Keep JSON events with a version field; no schema registry yet | Accepted (implemented) |
| 011 | Correlation ID propagation now, OpenTelemetry later | Step 1 implemented (Phase 1); step 2 prototyped and measured, **production pending your decision** |
| 012 | Measure before partitioning or sharding PostgreSQL | **Proposed** |
| 013 | No multi-tenancy in V3 | **Proposed** |
| 014 | Keep auth-service for now | **Proposed** |
| 015 | CI-built multi-arch images tagged by commit SHA | **Proposed** |
| 016 | Cache the alert summary in-process before reaching for Redis | Accepted (implemented) |
| 017 | Bulk indexing and monthly OpenSearch indices with a retention policy | Accepted (implemented, except `search_after`) |

---

## ADR-001 · Event-driven microservices over Kafka (Accepted)

**Context:** a SIEM is a pipeline: ingest, then detect, then triage, then investigate. Each stage has a different load profile and a different failure mode.

**Decision:** services communicate through Kafka topics. Synchronous HTTP is used only between the browser, the gateway and a service.

**Why:** Kafka decouples stages.
- If alert-service is down, detection keeps working, and alerts wait in the topic.
- New consumers can be added without changing producers. Search and threat-intel were added this way.

**Cost:**
- Eventual consistency: an alert appears a few hundred milliseconds after its event.
- More moving parts to operate.

## ADR-002 · Transactional outbox (Accepted)

**Context:** an accepted event must reach Kafka even if Kafka is down at that moment.

**Decision:** write the event and an outbox row in one PostgreSQL transaction. A relay publishes pending rows, using `FOR UPDATE SKIP LOCKED` so that several relays can run safely.

**Rejected alternatives:**
- *Write to Kafka directly from the request:* an event is lost if the broker is down.
- *Distributed transactions (2PC/XA):* Kafka does not take part in XA, and 2PC is slow and brittle.

## ADR-003 · At-least-once delivery with idempotent writes (Accepted)

Exactly-once delivery across a database and Kafka is not achievable in practice. Instead, every consumer write is **idempotent**: applying it twice has the same effect as applying it once. Examples:
- Deterministic alert IDs.
- `ON CONFLICT DO NOTHING`.
- Audit rows unique by `(topic, partition, offset)`.

Redelivery is therefore harmless.

## ADR-004 · Keycloak OIDC; every service validates JWTs (Accepted)

The gateway checks tokens and RBAC, and **every service checks them again**, including the `api-gateway` audience. This is defense in depth: a request that bypasses the gateway, for example from inside the Docker network, is still rejected.

## ADR-005 · Shared database, ownership per service (Accepted, revisit later)

Running one PostgreSQL on one VM is the cheapest reliable choice. Each service owns its tables and its Flyway history.

**Later:** one schema and one role per service, so that ownership is enforced by grants instead of convention (audit F17).

## ADR-006 · Single VM with Compose and Caddy (Accepted)

Kubernetes on a 2-OCPU VM would spend its resources running Kubernetes itself. Compose is simpler to explain, debug and recover. Helm remains the documented path for larger infrastructure.

---

## ADR-007 · Two-stage, partition-keyed detection (Accepted, implemented)

**Problem:** audit F1. Threshold and sequence state is per-JVM and events are keyed by a random ID. With 2 or more instances, or after a restart, attacks are missed without any error.

**Key concept:** Kafka guarantees that all records with the **same key** go to the **same partition**, and that a partition is consumed by **one instance** of a group. Stateful logic is correct across N instances only if all the data for one piece of state shares a key.

The difficulty is that different rules group by different fields (`sourceIp`, `username`, `host`), so no single ingestion key fits every rule.

**Options:**

| Option | How | Pros | Cons |
|---|---|---|---|
| A. Key events by source IP | Change the ingestion key | Trivial | Rules grouped by user or host are still wrong; one noisy IP creates a hot partition |
| B. Redis-backed state | Counters and sequences in Redis using Lua scripts | Any instance can process any event | A network round-trip per event per rule; sequence logic must be rewritten in Lua; Redis becomes a source of truth for detections; needs Redis persistence and high availability |
| **C. Re-key, then stateful stage** | Stage 1 (stateless, any instance) evaluates conditions and emits a `Hit` to `siem.detection.hits` keyed `ruleId\|groupKey`. Stage 2 consumes hits, so all hits for one group go to one instance. State is kept in a **Kafka Streams** state store whose changelog topic restores it after a restart or rebalance | Exact with N instances; survives restarts; no new infrastructure (Kafka Streams is a library); the existing `DetectionEngine` logic is reused inside a Processor | One more topic plus a changelog topic; stage-2 parallelism is bounded by the number of partitions of the hits topic; Kafka Streams is new to the codebase |

**Proposal:** option C.
- Partition count is the ceiling on parallelism: `siem.detection.hits` with 6 partitions allows up to 6 instances of stage 2.
- Event time is the event's `timestamp`, as it already is in the engine. Windows are evaluated per group in event time, as the engine already does.
- Duplicate alerts are still prevented by the deterministic alert ID.

**How it will be proven:**
1. A Testcontainers test starts 2 detection instances against one topic.
2. It sends a brute force from one IP, spread over many events.
3. It asserts exactly one alert.
4. It repeats the run with a restart mid-attack.

This test will be written first and must **fail on today's code**.

### Implementation (2026-12-10)

**Test results on the v2 code** (`DistributedDetectionIntegrationTest`, real Kafka through Testcontainers):

| Scenario | Before the change | After it |
|---|---|---|
| Control: one instance, no restart | 1 alert, correct | 1 alert |
| Two instances | **0 alerts**: the attack was missed | 1 alert |
| Restart after 3 of 5 events | **0 alerts**: the count was lost | 1 alert |

**Where the code lives:**
- **Stage 1:** `EventConsumer`.
- **Stage 2:** `CorrelationTopology`.
- **Engine:** split into `extract` (stateless) and `correlate` (pure function over a `CorrelationGroup`).
  - `evaluate()` runs both steps in memory for the rule sandbox and unit tests.
  - All 83 existing engine and catalogue tests pass unchanged.

**Choices made during implementation:**
- **In-memory store plus changelog, not RocksDB.**
  - The state is small: groups expire after their window.
  - RocksDB adds off-heap memory, roughly 50 MB or more per partition-store, which does not fit a 448 MB container.
  - Durability comes from the changelog either way. The cost is that a restart replays that instance's changelog before processing.
- **Rule changes:** each hit carries the rule version. A newer version clears its group, which replaces the old in-process `reset()`. A disabled rule deletes its groups.
  - This works across instances without coordination.
  - Hits from an instance that hasn't applied the change yet are still counted, not dropped.
- **Expiry:** a wall-clock punctuator deletes groups whose window and suppression ended more than `siem.detection.late-event-grace` ago (default 1 h). This replaces the old limit of 10,000 groups per rule (least-recently-used eviction).
- **Delivery:** `at_least_once`. Exactly-once (`exactly_once_v2`) would also make the alert output transactional, but downstream consumers would then need `read_committed`. Idempotent IDs already make duplicates harmless.
- **Failure handling:**
  - A record that cannot be deserialised is logged and skipped.
  - A processing exception replaces the stream thread.
  - `/actuator/health` turns DOWN if the stage stops.
- **Stage 1 sends:** all output records for one event are sent and *then* awaited together, replacing one blocking send per alert. This is part of finding F8.

**Costs accepted:**
- Two new topics: `siem.detection.hits`, and the changelog `detection-correlation-correlation-groups-changelog`.
- The `kafka-streams` jar, which pulls in `rocksdbjni`, so the detection image grows.
- The integration test adds about 3 minutes to CI.

## ADR-008 · Outbox for audit-relevant events (Accepted, implemented)

Move the outbox table and relay into `common` and reuse it in alert-service and incident-service. Analyst actions then reach `siem.audit` with the same guarantee as ingested events (audit F2).

**Cost:** one outbox table per service and one relay thread per service.

**Implementation:**
- `common/outbox`: `TransactionalOutbox.append(topic, key, payload)` inserts a row in the caller's transaction and refuses to run outside one. `ServiceOutboxRelay` claims rows with `FOR UPDATE SKIP LOCKED`, sends a batch, waits for the acknowledgements in order, marks the acknowledged prefix published, and retries the rest on the next tick. It uses its own idempotent `acks=all` producer. `SiemOutboxAutoConfiguration` turns both on when a service sets `siem.outbox.table`.
- Each service owns its table through its own Flyway migration: `siem_alert_outbox` (alert V3) and `siem_incident_outbox` (incident V3).
- `AlertService.history()` and `IncidentService` write to the outbox instead of the after-commit `kafka.send`. The analyst's request no longer waits on Kafka (`max.block.ms`) during an outage.
- **Duplicates:** a relay retry can land at a new Kafka offset, which `uq_audit_source` (topic, partition, offset) cannot detect. Every message therefore carries a `siem-message-id` header. audit-service V2 stores it in `source_message_id` under a partial unique index, and the insert uses `ON CONFLICT DO NOTHING`.
- **Metrics:** `siem_outbox_pending`, `siem_outbox_oldest_pending_seconds`, `siem_outbox_published_total`, `siem_outbox_publish_failures_total`, each tagged `outbox=<table>`.
- **Proof:** `AuditDeliveryIntegrationTest` acknowledges an alert while Kafka cannot accept the write, then lets Kafka recover. It failed on the old code (the entry never reached `siem.audit`) and passes on the new one. `AuditConsumerTest.outboxRetryAtANewOffsetIsStoredOnce` covers the dedupe.
- **Not changed:** ingestion keeps its own outbox for now (it has a different table shape and tuning). Merging the two is a follow-up, not a correctness issue. `siem.rules` from detection-service is still a direct send; rule changes are already in the detection service's own store.

## ADR-009 · Hash-chained audit log (Accepted, implemented)

**Mechanism:** `hash_n = SHA-256(hash_{n-1} ‖ canonical_json(row_n))`. Changing any past row changes its hash and breaks every later link. A verification endpoint walks the chain.

**Ordering:** audit-service consumes 3 partitions concurrently. Keeping one chain per partition (`chain_id = partition`) means no global lock is needed.

**Limits (to be documented in the UI as well):**
- The chain is **tamper-evident, not immutable**. An attacker with database write access can recompute the whole chain.
- Real protection needs the chain head anchored outside the attacker's reach, such as a periodic export to object storage with write-once/object lock. That is a later step.

**Implementation:**
- **Chain key refined to topic-partition** (`siem.audit-0`, `siem.rules-2`, ...), not just the partition number. audit-service reads three topics, so "partition 0" alone would interleave three independent orderings.
- **Hash:** `entry_hash = SHA-256(canonical(entry))`. The canonical form contains a version tag, the chain ID, the sequence number, `prev_hash` and every stored column. Each field is length-prefixed (`<len>:<value>`, `~` for null) rather than JSON, so the encoding has no key-order or escaping choices, and two different entries can never encode to the same bytes. Timestamps are hashed exactly as the `TIMESTAMP` column stores them (microsecond wall clock), so verification doesn't depend on the verifier's time zone. Code: `AuditChain`.
- **Writing:** `AuditRepository.append` runs in one transaction. It locks the chain's row in `siem_audit_chain_head` (`FOR UPDATE`), skips duplicates (same Kafka coordinates or same outbox message ID), inserts the linked entry, then advances the head. A unique index on `(chain_id, chain_seq)` is the backstop: without the lock, concurrent writers fail loudly on it instead of forking the chain (checked by removing the lock: `AuditChainConcurrencyTest` then fails with a duplicate-key error).
- **Old rows:** rows written before migration V3 cannot be chained, because the append-only trigger forbids the backfill `UPDATE`. V3 records the highest existing id in `siem_audit_chain_start`. Older unchained rows are reported as `legacyEntries`; any unchained row above that id is tampering.
- **Verifying:** `GET /api/audit/verify` (ADMIN, SOC_MANAGER) reads one REPEATABLE READ snapshot, walks each chain in pages of 2,000, and reports per chain the first entry that is missing, mislinked or doesn't match its hash. It also compares the chain's end with the head, so deleting the newest entries is caught. The response includes each head hash for external anchoring. The Platform page has a **Verify integrity** button and shows the limits next to it.
- **Proof:** `AuditChainTest` covers an untouched log, an edited entry (reported at that entry), a deleted middle entry, deleted newest entries (caught by the head), a row inserted without a chain, and a redelivery that must not extend the chain. Each tamper case disables the trigger first, as a table owner could. `AuditChainConcurrencyTest` covers 4 concurrent writers × 25 entries on one chain.
- **Not built:** anchoring the heads outside the database, and a scheduled verification with a metric/alert. Verification cost grows linearly with the log size.

## ADR-010 · JSON events with a version field; no schema registry yet (Accepted, implemented)

**Context:** events are JSON today and validated by Java records plus Bean Validation.

**Decision:**
- Add `schemaVersion` to the event envelopes and validate on consume (the existing DLT handles failures).
- Do **not** add a Schema Registry with Avro or Protobuf yet.

**Why:**
- A registry is another stateful service to run on a 12 GB VM.
- Every producer and consumer is in this one repository and built together, so compatibility is already checked at compile time.

**Revisit when:** a producer outside this repository appears, such as a separate log shipper.

**Implementation:**
- **What already existed:** `SecurityEvent`, `SiemAlert` and `CorrelationHit` carried `schemaVersion`. Three listeners had their own required-field checks, each with different rules (detection didn't require a timestamp; threat-intel didn't require a type or severity). incident-service, search-service and the rule replay had none, and nothing checked the version.
- **What was proven missing:** `AlertContractIntegrationTest` (incident-service) sends an alert with no rule followed by a valid one on the same partition. Before this change, the bad alert reached PostgreSQL, failed a NOT NULL constraint, and was retried through the full ~15 s backoff before being dead-lettered, holding up the valid alert behind it. After it, the alert is dead-lettered on arrival, never opens an incident, and the valid alert is correlated.
- **Contract:** `MessageContract` in `common` (`schemaVersion()`, `latestSchemaVersion()`, `contractViolations()`), implemented by `SecurityEvent` (id, timestamp, eventType, severity), `SiemAlert` (id, createdAt, ruleId, severity) and `RuleChange` (ruleId, action, severity for `SET_SEVERITY`; new `schemaVersion` = 1). The three per-listener checks were removed in favour of this one.
- **Enforcement:** `ContractValidatingJsonDeserializer` replaces `JacksonJsonDeserializer` as the `ErrorHandlingDeserializer` delegate in all five typed consumers. A violation throws in deserialization, so the record goes to the DLT immediately with its original bytes.
- **Version policy (`SchemaVersions`):** missing → 1; below 1 → rejected; newer than known → accepted and counted (`siem_kafka_newer_schema_records_total`), logged once per topic/type/version. Rejecting newer versions was considered and not chosen: it would contradict the additive-fields rule already documented on `SecurityEvent`, and it would turn every producer-first rolling deploy into a DLT flood.
- **Envelopes:** `AlertHistoryEntry` (`siem.audit`, v1) and `IncidentEvent` (`siem.incidents`, v2) now write `schemaVersion`. audit-service checks it on the raw JSON with the same policy.
- **DLT reason:** the shared error handler adds a `siem-dlt-reason` header with the root cause, because Spring's own `kafka_dlt-exception-message` only says "failed to deserialize" for these records.
- **Not changed:** the internal Kafka Streams topic `siem.detection.hits` (written and read by detection itself) keeps its `LogAndContinueExceptionHandler`.

## ADR-011 · Correlation IDs now, OpenTelemetry later (Proposed)

**Step 1 (S):** carry `X-Correlation-Id` into the MDC, Kafka headers and JSON logs.

**Step 2 (Phase 4):** add the OpenTelemetry Java agent and a collector.
- Benefit: real cross-service traces.
- Cost: about 300–500 MB more RAM for a collector and a trace store such as Tempo or Jaeger. That is affordable on A1, but it is a deliberate choice for you to approve.

**Step 2 measured (2026-12-13, decision: measure first, production pending).**

*Setup:*
- Prototype in `infrastructure/otel/`: agent 2.34.0 in all 9 JVMs with unchanged flags and 448 MB limits. Collector 0.140.0, then Jaeger 1.76.0 in memory. Sampling 100% (worst case), traces only.
- Method `infrastructure/otel/measure.sh`, on the verify stack, same machine as Phase 3:
  - recreate the services;
  - settle for 2 minutes;
  - run the dashboard load at 20/s for 120 s.
- One run each, so p99 differences are within noise. A first OTel run without the collector running was discarded.

*Results:*

| | Without | With OTel | Change |
|---|---|---|---|
| Memory, 9 JVMs idle | 2,507 MiB | 3,439 MiB | **+932 MiB** (+76 to +111 per JVM) |
| Collector + Jaeger | — | 35 + 106 MiB | +141 MiB |
| Busiest JVM under load (alert-service) | 408 of 448 MiB | **444 of 448 MiB (99%)** | Limits must rise |
| Spring start time | 11–16 s | 14–22 s | +3–6 s per service (≈ +30%) |
| CPU during the load, 9 JVMs | 95.7 s | 103.5 s | +8% |
| Latency p50 / p95 | e.g. alerts 7.1 / 15.8 ms | 6.7 / 18.5 ms | p50 unchanged, p95 +1–3 ms |
| Failed requests | 0 | 0 | — |

**What the traces show:**
- **Gateway → service** traces are complete.
- **The transactional outbox breaks the chain.** The relay publishes later, in its own trace, so an event's downstream work (detection, alerts, incidents, threat intel: one 68-span trace) hangs off the relay batch, not off the request that sent the event.
- **Noise:** ~75% of traces were empty outbox polls, JDBC polling, and dashboard reads of summaries.

**Before production, if adopted:**
1. Store `traceparent` in outbox rows and restore it in the relays, as Phase 1 did for the correlation ID.
2. Turn off spans for scheduled polling, and sample about 10%.
3. Raise the JVM memory limits by ~128 MB each: about **+1.2 GB of memory limits** in total, ≈ 5.1 of the Oracle host's 12 GB in use.

**Recommendation:** affordable, but not yet worth it. The correlation ID already ties one request's logs together across services, including across the outbox, and the traces would need items 1–2 above before they are better than that. Revisit when a latency problem needs span-level timing.

## ADR-012 · Measure before partitioning or sharding (Proposed)

The order is:
1. Indexes, which already exist.
2. Keyset pagination.
3. Retention.
4. Monthly partitions on `siem_event`, once a measured table size or slow-query evidence justifies them.

**No sharding:** a single PostgreSQL handles far more than a demo SOC produces. Sharding is documented as a future design only:
- Shard key: tenant, then time.
- Trade-offs: cross-shard queries and rebalancing.

## ADR-013 · No multi-tenancy in V3 (Proposed)

Tenancy cuts across every table, cache key, Kafka key and permission, and it is easy to get subtly wrong. A single-organisation SOC does not need it.

**Prepared for later:** cache keys get a namespace prefix now. The future approach would be a `tenant_id` column plus PostgreSQL row-level security.

## ADR-014 · Keep auth-service for now (Proposed)

At 69 lines it adds little. Merging it into the gateway would remove one JVM (about 450 MB). It is deferred because it is a routing and Helm change with no functional gain. To be revisited in Phase 6.

## ADR-015 · CI-built multi-arch images tagged by SHA (Proposed)

**Today:** `deploy.sh` builds images on the VM. Builds are slow on 2 OCPUs, and what gets deployed was never tested as an image.

**Proposal:**
- CI builds `linux/amd64` and `linux/arm64` images with `docker buildx`.
- It pushes them to GHCR (free for public repositories) tagged with `sha-<commit>`.
- `deploy.sh` pulls the exact tags.
- `latest` is never deployed.

## ADR-016 · Cache the alert summary in-process before reaching for Redis (Accepted, implemented)

**Decision (2026-12-12):** option A, approved.

**Context (measured, docs/v3/PERFORMANCE.md):**
- With 200,000 alerts, 96% of database time under dashboard load is the four whole-table aggregates behind `GET /api/alerts/summary`.
- Every open tab recomputes them every 10 s. alert-service saturates at about 40 refreshes/s (≈ 400 tabs): p50 9.5 s.
- Computing them in one pass is **not** a fix. `GROUPING SETS` measured 122 ms against ~94 ms for the four separate queries.
- The cost grows with the table, not with the number of people looking at the result. So the lever is computing it once per short interval and sharing the answer.
- Nothing else on the dashboard needs a cache: incidents, events and the detection summary stay under 70 ms p95 at 20 refreshes/s. Threat-intel lookups are not on the dashboard's path.

| Option | How | Gains | Costs |
|---|---|---|---|
| **A. In-process cache** | The summary is held in alert-service memory for 5 s ± 1 s jitter. One computation at a time per instance (single-flight); others wait for it or get the previous value. Evicted locally on every alert write. Hit/miss/compute-time metrics. | At most one computation per 5 s per instance, whatever the number of tabs. No new dependency, so Redis being down can't break it. | With N instances, N computations per 5 s, and a write on one instance doesn't evict another's copy (up to 5 s stale). Neither matters at one instance per service (ADR-006). |
| B. Redis cache-aside (the roadmap's F12) | Shared entry with TTL + jitter, cross-instance single-flight via `SET NX` lock, DB fallback when Redis is down. | One computation per 5 s for the whole cluster; one eviction for all instances. | alert-service gains a runtime dependency and a network hop, plus failure modes (Redis down, lock expiry) that need tests. It pays off only with several instances. |
| C. Maintained counters | Summary rows updated in the same transaction as every alert write. | Always exact, O(1) to read. | Every write touches a hot counter row (lock contention); top-10 rules still needs a query; drift risk. |

**Proposal:** A now, behind a small `SummaryCache` interface, so B can replace it when alert-service runs more than one instance.
- Authorization is not cached: every request still validates its JWT.
- PostgreSQL stays the source of truth.
- Staleness is at most ~6 s, which is shorter than the dashboard's own 10 s refresh.
- **Success check:** rerun the 20/s and 40/s dashboard scenarios; the summary's share of DB time should collapse and 40/s should no longer saturate.

**Implemented:** `SummaryCache` / `InProcessSummaryCache` in alert-service.
- Settings: `siem.alerts.summary-cache.ttl` (default 5s; 0 turns it off) and `siem.alerts.summary-cache.jitter` (1s).
- `AlertService` evicts after the commit of a new alert or a status change.
- Metrics: `siem_cache_requests_total{cache="alert_summary",result=hit|miss|stale|fallback}` and `siem_cache_compute_seconds`.
- **Measured:** summary p95 829 → 4.6 ms at 20 refreshes/s and 16.6 s → 12.3 ms at 40/s; 35 computations instead of ~8,200 (docs/v3/PERFORMANCE.md).

## ADR-017 · Bulk indexing and monthly OpenSearch indices with retention (Accepted)

**Decision (2026-12-12):** approved as proposed, with **90 days** of searchable retention.

**Context (measured):**
- search-service indexes 440–485 events/s with one `PUT /_doc` per event, about 10× slower than any other consumer. It is now the pipeline's bottleneck.
- There is one ever-growing index per type with dynamic mappings, the default 1 s refresh, and no retention. OpenSearch already used 848 MiB of its 1 GiB container after 200k events.

**Proposal:**
1. **Bulk writes.** A Kafka batch listener sends one `_bulk` request per poll (up to 500 records). Per-item failures are retried, then dead-lettered, so one bad document doesn't fail the batch. Expected to remove most of the per-request overhead; **to be measured** with `drain.sh`.
2. **Monthly indices** `siem-events-YYYY.MM` / `siem-alerts-YYYY.MM`, chosen from the record's own timestamp, behind an index template:
   - explicit mappings (keyword vs text, no dynamic `.keyword` copies);
   - 1 shard, 0 replicas (single node);
   - `refresh_interval: 5s`, so documents become searchable up to 5 s later (the dashboard refreshes every 10 s).
   - Searches read `siem-events-*`, so the existing single index stays readable until it ages out.
3. **Retention with ISM.** A policy deletes indices older than the retention period. Deleting a whole month's index is cheap; deleting documents one by one is not.
   - **Retention: 90 days** (decided 2026-12-12). PostgreSQL keeps its own copy and is unaffected; this only bounds the search index.
4. **Deep pages** use `search_after` (the keyset idea of F9, for OpenSearch).

**Implemented (2026-12-12):** items 1–3.
- **Batch listeners** in search-service. The first failed record is named with `BatchListenerFailedException`, so the shared error handler commits the records before it and retries or dead-letters only that one. Per-document 429/5xx is retried; other statuses are not.
- **Monthly indices.** `_index_template/siem-events` and `siem-alerts` are put at startup, and before the first write if that failed.
- **Retention.** ISM policy `siem-retention`, attached through `ism_template`, deletes a monthly index at `retention + 31` days (121 days for 90). That way the newest document in it has had its full 90 days. Configured with `siem.search.retention-days`.
- **Measured:** search indexing went from 440–485 to ~5,300 events/s (docs/v3/PERFORMANCE.md).
- **Not done: item 4 (`search_after`).** The search API returns at most 100 newest hits and has no paging, so there is no deep page to fix yet. It belongs with whatever adds search paging.
- **Pre-V3 indices** `siem-events` and `siem-alerts` are still read, through the `siem-events*` pattern. They are not ISM-managed, and nothing deletes them automatically. Removing them is a manual, deliberate step (docs/operations.md).

**Costs:**
- About 2 shards per month of retention (each a few MB of heap).
- An index-template bootstrap step at search-service start.
- Documents become searchable 5 s later instead of 1 s.

