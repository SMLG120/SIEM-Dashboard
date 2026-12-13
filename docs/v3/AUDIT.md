# SIEM V3 · Phase 0 Audit

*Audited on 2026-12-10 against branch `feat/oracle-a1-deploy` (commit `aedd110`), by reading the code.*

**Status: Phase 0 only.** Nothing in the application changed during this audit. Every finding cites the file where it was observed.

**Labels used throughout:**
- **Implemented** means the code exists today.
- **Proposed** means it is a recommendation awaiting approval.

Related documents: [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md) · [TECHNICAL_ROADMAP.md](TECHNICAL_ROADMAP.md) · the existing [../architecture.md](../architecture.md), which remains the reference for v2.

---

## 1. Repository and Git state (verified)

| Item | State |
|---|---|
| Current branch | `feat/oracle-a1-deploy` |
| Unpushed work | `aedd110`, the Oracle A1 overlay. This commit exists **only on this machine** |
| `25ba3af` (prod hardening) | On `origin/feat/v2-siem-hardening`, **not on `main`** |
| Local `main` | 17 commits behind `origin/main` (needs a fast-forward pull, which is safe) |
| Untracked | `INFRASTRUCTURE.md`, `infrastructure/deploy/smoke-test.sh`, `docs/v3/` |
| Modified | `.gitignore` (adds root-only `/public/`) |
| Other refs | `codex/turn-diffs/checkpoints/...`, a local checkpoint ref left by another tool. Untouched |
| Secrets in history | None found. All 29 commits on all refs were scanned for token markers |
| Docker daemon | Not running during the audit, so no live checks were possible |

**Size of the code:**

| Module | Java files | Lines | Test classes | Flyway migrations |
|---|---|---|---|---|
| common | 17 | 596 | 3 | — |
| api-gateway | 3 | 202 | 3 | — |
| auth-service | 3 | 69 | 1 | — |
| ingestion-service | 10 | 746 | 3 | 3 |
| detection-service | 26 | 1,662 | 7 | — |
| alert-service | 12 | 757 | 2 | 2 |
| incident-service | 20 | 911 | 3 | 2 |
| threat-intelligence-service | 10 | 502 | 2 | 1 |
| audit-service | 8 | 306 | 2 | 1 |
| search-service | 9 | 597 | 4 | — |
| **Frontend** (React 19, TS 5.7, Vite 7) | 9 pages, ~3.2k lines | | 0 unit tests, 1 Playwright spec | |

## 2. Versions and compatibility

| Component | Version | Assessment |
|---|---|---|
| Java | 21 (Temurin) | LTS, fine |
| Spring Boot | 4.1.2 | Current |
| Spring Cloud | 2025.1.4 | Matches Boot 4.1 |
| Kafka | 3.7.0 (KRaft) | Fine. Kafka Streams 3.7 is available without adding infrastructure |
| PostgreSQL | 16 | Supports declarative partitioning, which partitioning would need |
| OpenSearch | 2.15.0 | Supports `_bulk`, index templates and ISM (index lifecycle) |
| Redis | 7 | Fine |
| Keycloak | 26.7.4 | Current |
| React / Vite / TS | 19 / 7 / 5.7 | Current |

**ARM64 (needed for Oracle A1):**
- I could not verify the image manifests because Docker was down.
- Strong indirect evidence: this Mac is `arm64` and the stack has already run here.
- The one image not exercised here is `kafka-ui`, which is optional.
- I will verify with `docker manifest inspect` before deploying.

## 3. Current architecture (implemented)

```text
                         ┌───────────── Caddy (prod only, TLS) ─────────────┐
 Browser ── React SOC ──►│  /  → frontend   /api → gateway   /auth → Keycloak │
                         └───────────────────────────┬───────────────────────┘
                                                     ▼
                     api-gateway (Spring Cloud Gateway, WebFlux)
                     JWT + audience · RBAC by path · Redis rate limit · X-Correlation-Id
                                                     │ HTTP (routes by service name)
   ┌──────────────┬──────────────┬───────────────┬───┴──────────┬───────────────┬────────────┐
   ▼              ▼              ▼               ▼              ▼               ▼            ▼
ingestion      detection      alert          incident       threat-intel     search       audit
   │ 1 tx: siem_event + outbox                                                             ▲
   │ OutboxRelay (SKIP LOCKED, 250 ms poll)                                                │
   ▼                                                                                       │
 Kafka siem.events (3 partitions, KEY = event id) ─┬─► detection ─► siem.alerts ─┬─► alert ─┤ siem.audit
                                                   ├─► threat-intel (sightings)  ├─► incident┤ siem.incidents
                                                   └─► search (OpenSearch)       └─► search  │
                                       detection ─► siem.rules (compacted) ─────────────────┘
 PostgreSQL 16: one shared `siem` DB, per-service tables and Flyway history tables
 Redis: gateway rate-limit buckets only        Prometheus ◄── /actuator/prometheus (all)
```

## 4. Findings

Each finding states:
- **Exists:** what the code does today.
- **Why it matters:** the concept behind the problem.
- **Consequence:** what goes wrong in practice.
- **Fix:** the proposed change.
- **Size:** S (≤1 day), M (2–4 days) or L (1–2 weeks).
- **When:** Now or Later.

### 4.1 Critical: correctness of detection

#### F1 · Detection state is split across instances and lost on restart (Size L, Now) · **Fixed (ADR-007)**
- **Exists:** Events are published with the **event id** as the Kafka key (`EventIngestService.java:98`). Threshold and sequence rules keep their counters in a `ConcurrentHashMap` inside one JVM (`DetectionEngine.java:50`).
- **Why it matters:** Kafka assigns a record to a partition by hashing its key. Within a consumer group, each partition goes to exactly one instance. A random key scatters events from the same attacker IP across all 3 partitions. With 2 or more detection instances, each one sees only part of the attack.
- **Consequence:**
  - A brute force of 10 failed logins can show up as 4 + 3 + 3 on three instances. No instance reaches the threshold, so **the attack is silently missed**.
  - The same happens with a single instance across a restart or deploy, because the counters reset.
  - This blocks horizontal scaling of the most important service.
- **Fix (proposed, ADR-007):** a two-stage detection.
  1. Stateless matching produces "hits". Each hit is re-published to `siem.detection.hits`, keyed by `ruleId|groupKey`.
  2. A stateful stage reads that topic, so every hit for one group lands on one partition and one instance.
  3. That state lives in a **Kafka Streams state store backed by a changelog topic**, so it survives restarts and rebalances.
  - No new infrastructure is needed: Kafka Streams is a library on top of the Kafka you already run.

#### F2 · Analyst actions reach the audit log only on a best-effort basis (Size M, Now) · **Fixed (ADR-008)**
- **Exists:**
  - Alert transitions send to `siem.audit` *after* commit with a send that nothing waits for (`AlertService.java:64`).
  - Incident events are sent the same way (`IncidentKafkaConfig.java:36`).
  - `docs/architecture.md` calls this "best-effort".
- **Why it matters:** this is the **dual-write problem**. Writing to the database and to Kafka are two separate operations, and a crash between them loses the second write. You already solved this for ingestion with the outbox.
- **Consequence:** a broker outage or a crash right after an analyst closes an alert leaves a gap in the audit trail. For a SIEM, an incomplete audit trail is a credibility problem: it is the first thing an assessor checks.
- **Fix:** move the outbox into `common` and reuse it in alert-service and incident-service. The proven pattern is reused, not reinvented.

### 4.2 Security

#### F3 · Audit log is tamper-resistant, not tamper-evident (Size M, Now) · **Fixed (ADR-009); external anchoring still open**
- **Exists:** triggers reject `UPDATE`/`DELETE` on `siem_audit_log`. The table owner can still disable them, as `docs/architecture.md` already admits.
- **Fix:** add a **hash chain**:
  - Each row stores `prev_hash` and `hash = SHA-256(prev_hash ‖ canonical(row))`.
  - A `GET /api/audit/verify` endpoint recomputes the chain and reports the first broken link.
  - One chain per Kafka partition (3 chains) keeps ordering simple.
- **Honest limit:** this detects tampering but cannot prevent it. Someone with DB access could rewrite the whole chain. Making that impossible needs the latest hash anchored outside the database, such as a periodic export to write-once storage. That part is documented for later, not built.

#### F4 · Correlation ID stops at the gateway (Size S, Now) · **Fixed (Phase 1)**
- **Exists:** the gateway creates and echoes `X-Correlation-Id` (`ApiGatewayApplication.java:24-39`). No service reads it into its logs or copies it into Kafka headers, and there is no JSON logging.
- **Consequence:** you cannot follow one request from the HTTP call through Kafka to the alert, which makes incident forensics on your own platform hard.
- **Fix:**
  1. Put the correlation ID in the logging context (MDC) in `common`.
  2. Copy it into Kafka record headers on send and restore it on receive.
  3. Turn on structured JSON logging, which Spring Boot 4 supports natively.
  - OpenTelemetry tracing is deferred to Phase 4 (see ADR-011).
- **Outcome:** `common.correlation` carries one ID from the HTTP call to the alert. A servlet filter puts `X-Correlation-Id` in the MDC (fresh ID when absent or unsafe); a producer interceptor copies it into the `siem-correlation-id` header of every Kafka record; a record interceptor restores it for each consumed record; the Streams correlation stage restores it itself. All three outboxes store it with the row (new nullable `correlation_id` columns), because their relays send from another thread. Text logs show it on every line via a shared default `logging.pattern.correlation`; JSON logs are Boot's ECS format, on by default in Helm and one env var away in Compose (nothing in Compose collects logs, and operators read `docker logs`). Tests: unit tests for each piece; ingestion and alert integration tests prove the ID survives the outbox (alert's across a broker outage); detection's proves an alert from the Streams stage carries the ID of the events that caused it.

#### F5 · Inconsistent error responses (Size S, Now) · **Fixed (Phase 1)**
- **Exists:** `problemdetails` (standard RFC 9457 error JSON) is enabled in only 3 of the 9 services (alert, auth, incident). There is no `@RestControllerAdvice` anywhere.
- **Consequence:** clients see different error shapes from different services, and an unhandled exception could include internal details in the response.
- **Fix:** one shared error handler in `common`, enabled in every service.
- **Outcome:** the premise was partly out of date: all 8 servlet services already had `problemdetails` enabled, so handled errors were problem+json. The gap was everything that falls through to `/error` (unexpected exceptions, `@ResponseStatus` exceptions such as incident's `NotFoundException`, `sendError`) and the gateway's own errors (unknown route, unreachable service), which used Boot's legacy `timestamp/error/path` shape. A shared `ProblemDetailErrorController` in `common` replaces Boot's `BasicErrorController` in every servlet service, and a WebFlux `ProblemDetailErrorHandler` does the same in the gateway. Both add `correlationId` (a `ResponseBodyAdvice` adds it to the problem bodies Spring MVC renders itself), the gateway answers 503 rather than 500 when a routed service refuses connections, and neither puts a 5xx cause in the body (tests assert that a password-like exception message and "Connection refused" with an internal address do not leak). Spring Security's 401/403 responses remain empty-bodied with `WWW-Authenticate`, which is the standard shape for them.

#### F6 · Accepted risks on a single host (Later)
- Kafka is PLAINTEXT, OpenSearch runs without its security plugin, and Kafka has replication factor 1.
- On one VM where these ports are not published (verified in `docker-compose.prod.yml`), this is acceptable and documented.
- It becomes **required** before any multi-host deployment: Kafka SASL_SSL, the OpenSearch security plugin, and TLS between services.

#### F7 · No multi-tenancy (decision: do not add it now)
- **Exists:** there are 0 references to "tenant" in the code.
- **Recommendation:** do not build tenant isolation for a single-organisation SOC demo. It touches every table, cache key, Kafka key and query, so it is the kind of change you design in once. Doing it halfway is worse than not doing it.
- ADR-013 records this decision and how to add tenancy later (a `tenant_id` column with PostgreSQL row-level security).
- Cache keys will include a namespace prefix now, so tenancy can be added later without a cache migration.

### 4.3 Performance bottlenecks

#### F8 · Outbox relay and alert publishing wait on every single message (Size S, Now) · **Fixed (Phase 1)**
- **Exists:**
  - `OutboxRelay.java:85` calls `kafkaTemplate.send(...).get(...)` inside the loop, once per message.
  - `EventConsumer.java:75` does the same for each alert.
- **Why it matters:** each `.get()` waits a full broker round-trip, typically 2–10 ms with `acks=all`. So throughput is limited to 1 / round-trip, about 100–500 events/s per relay thread, no matter how fast the CPU is.
- **Fix:**
  - Send the whole batch first, then wait on all the futures together. Kafka batches the sends internally.
  - Enable the idempotent producer, so retries cannot create duplicates.
  - Expect a large improvement, but the number will be **measured before and after**, not promised.
- **Outcome:** detection's half was already fixed by ADR-007 (`EventConsumer` sends all of an event's output, then waits once). Ingestion's relay now sends a whole locked batch, waits for the acknowledgements in order, marks the acknowledged prefix in one `UPDATE`, and stops at the first failure so order is kept. `acks=all` + `enable.idempotence` were already explicit in ingestion and are now explicit in detection (they are also Kafka's defaults since 3.0).
- **Measured** with `OutboxRelayBenchmarkTest` (opt-in: `-Dsiem.benchmark=true`): drain 5,000 queued events into a single-node Kafka 3.7 broker (Testcontainers) on the development Mac (Docker Desktop, 10 CPUs), batch size 200, 3 runs after a 500-event warm-up:

  | | run 1 | run 2 | run 3 |
  |---|---|---|---|
  | Before (wait per message) | 135 events/s (37.1 s) | 137 events/s (36.6 s) | 143 events/s (34.9 s) |
  | After (wait per batch) | 16,004 events/s (0.31 s) | 20,143 events/s (0.25 s) | 21,643 events/s (0.23 s) |

  About 7 ms per message before: one broker round-trip plus the producer's `linger.ms` (5 ms by default in Kafka clients 4.x), paid one message at a time. These are local-broker numbers; on a real network the old design loses more, because it pays the extra latency per message instead of per batch. Not measured: the Oracle A1 host, a multi-broker cluster.

#### F9 · Alert list uses OFFSET pagination and COUNT(*) (Size S, Now) · **Fixed (Phase 3)**
- **Exists:** `AlertRepository.java:197-202` runs `COUNT(*)` and then `LIMIT … OFFSET …`. Events already use keyset (cursor) pagination (`EventRepository.java:101`), and audit and incidents use plain `LIMIT`.
- **Why it matters:** `OFFSET 10000` makes PostgreSQL read and discard 10,000 rows. A keyset query (`WHERE (created_at, id) < (:t, :id)`) jumps straight to the page using the index, so its cost stays the same on any page.
- **Fix:**
  - Use keyset pagination on alerts, incidents and audit.
  - Make `total` optional or estimated.
  - Keep `page` working for old clients as a backward-compatible fallback.
- **Outcome:**
  - `GET /api/alerts/search?cursor=` pages by keyset for both sort orders, using new indexes `(created_at DESC, id DESC)` and a severity-rank expression index (V5). `?page=` still works.
  - `total` is exact up to 10,000, with `totalExact`. The legacy list no longer counts at all.
  - The dashboard's Previous/Next uses cursors.
  - Measured (docs/v3/PERFORMANCE.md): page 3000 is 138.8 ms p50 by OFFSET before, 3.3 ms by cursor after, and every depth costs about the same.
  - Incidents and audit were left as they are: they never used OFFSET (plain `LIMIT`, newest first), so they had no deep-page cost to remove. `KeysetCursor` in `common` is ready if they get paging.

#### F10 · OpenSearch writes one document per HTTP request into one ever-growing index (Size M, Now) · **Fixed (Phase 3, ADR-017)**
- **Exists:** `OpenSearchSearchIndex.java:86` sends `PUT /{index}/_doc/{id}` for each record. There is one index per type, with no index template, rollover or retention.
- **Fix:**
  - Use a Kafka batch listener that sends one `_bulk` request per poll.
  - Use time-based indices (`siem-events-YYYY.MM`) with an index template.
  - Add an ISM retention policy and a lower refresh interval.
  - Search uses `search_after` for deep pages.
- **Outcome:**
  - One `_bulk` request per Kafka poll took search indexing from 440–485 to ~5,300 events/s, measured with `drain.sh`.
  - Monthly indices get an explicit-mapping template (0 replicas, 5 s refresh) and the 90-day ISM retention policy, both approved in ADR-017.
  - Tested against a real OpenSearch 2.15 container, including the old single index staying readable.
  - `search_after` is deferred until search has paging.

#### F11 · `siem_event` grows forever (Size M, Later)
- **Exists:** there are good composite `(column, timestamp DESC)` indexes, but no partitioning or retention. Outbox rows *are* cleaned after 7 days, which is good.
- **Fix:** monthly declarative partitions on `timestamp`, plus a retention job that detaches and drops old partitions.
- **Why later:** partitioning has real migration cost. The data volume will be measured first (ADR-012).

#### F12 · Redis is used only for rate limiting (Size M, Phase 3) · **Fixed (Phase 3, ADR-016)**
- **Fix:** add a cache-aside layer for dashboard aggregates (`AlertRepository` summary queries), threat-intel lookups and incident summaries. It needs:
  - TTL plus random jitter.
  - Single-flight locking to prevent stampedes.
  - Hit and miss metrics.
  - A fallback to the database when Redis is down.
- Authorization is never cached: the JWT is checked on every request.
- Redis is never the source of truth.
- **Benefit:** this needs to be measured. The dashboard refreshes every 10 s per open tab (`hooks.ts:37`), so the aggregate queries run repeatedly.
- **Outcome:**
  - Measuring first narrowed the target. Only the alert summary needed a cache: its whole-table aggregates were 96% of database time under dashboard load. Incident lists, events and the detection summary stayed in single-digit milliseconds, and threat-intel lookups are not on the dashboard's path.
  - Per ADR-016 (approved), the cache is in-process with TTL + jitter, single-flight, eviction after commit, a fallback to the previous value, and hit/miss metrics. That means no new runtime dependency. The interface lets Redis replace it when alert-service runs several instances.
  - Measured: summary p95 829 → 4.6 ms at 20 refreshes/s, and alert-service no longer saturates at 40/s.

### 4.4 Reliability and architecture

#### F13 · Graceful shutdown is configured only in ingestion (Size S, Now) · **Fixed (Phase 1)**
- **Exists:** `server.shutdown: graceful` is set only in `ingestion-service/application.yml`.
- **Consequence:** during a deploy, other services can cut off in-flight HTTP requests and stop consumers in the middle of a batch. Redelivery is safe because writes are idempotent, but it is untidy and it lengthens rebalances.
- **Fix:** put the setting in shared config in `common`.
- **Outcome:** the premise was out of date. Spring Boot 4.1 already defaults to `server.shutdown=graceful` with a 30 s phase timeout, so every service drains on SIGTERM. The real gap was the container runtime: no `stop_grace_period` was set, so the engine default applied. On the Docker Desktop used for verification that default is 1 s, and api-gateway was SIGKILLed (exit 137) on every stop; with `docker stop -t 30` it exits cleanly (143) in 2.4 s. Fixed with `stop_grace_period: 40s` on every Spring service in Compose and `terminationGracePeriodSeconds: 40` in Helm (the Kubernetes default, 30 s, equals Boot's phase timeout and leaves no margin). Measured afterwards: gateway exit 143 in 2.6 s.

#### F14 · "Recent alerts" lives in detection-service memory (Size S, Now) · **Fixed (Phase 1)**
- **Exists:** `RecentAlertStore` is an in-JVM list read by `DetectionSummaryController`.
- **Consequence:** with 2 instances, each returns a different list, and a restart empties it.
- **Fix:** serve recent alerts from alert-service, whose PostgreSQL data is authoritative, and remove the store.
- **Outcome:** removed `RecentAlertStore`, the `recentAlerts` field of `GET /api/detection/summary` and `GET /api/detection/alerts/{id}`. Nothing used them: the dashboard, the e2e tests and the scripts already read alerts from alert-service, which serves the same data from PostgreSQL (`GET /api/alerts/{id}`, `GET /api/alerts/search?sort=created`). The summary keeps its per-instance counters, documented as such.

#### F15 · Layering is "package by feature" with no internal boundaries (Size M, incremental)
- **Exists:** each service is one flat package in which controller, service, repository and records sit side by side. This is fine at about 1,000 lines per service.
- **Recommendation:** do **not** restructure everything into Clean Architecture now.
  - Introduce `api` / `application` / `domain` / `infrastructure` sub-packages only in detection, alert and incident, as those services are touched.
  - Detection is the most complex service at 1,662 lines; its rule engine is already pure logic and becomes `domain`.
  - Restructuring every service at once would create a huge diff that is hard to review, for little gain.

#### F16 · auth-service is almost empty (Later, decision)
- **Exists:** 69 lines; it is a facade over Keycloak.
- **Recommendation:** keep it for now, because changing the gateway routes and Helm values has a cost. ADR-014 records the option to merge it into the gateway. Unnecessary microservices count as architectural debt, not as an achievement.

#### F17 · One shared database (accepted, documented)
- **Exists:** all services use one `siem` database with per-service tables. Each service has its own Flyway history table, and all connect as the `siem_service` role.
- **Assessment:** this is a pragmatic choice on a single VM. Ownership is enforced only by convention.
- **Later:** one schema plus one DB role per service, so that, for example, alert-service *cannot* write to `siem_audit_log`. That is a cheap form of least privilege.

### 4.5 Infrastructure and deployment blockers

| # | Blocker | Who |
|---|---|---|
| D1 | `aedd110` exists only locally. Push it and open a PR | Me, with your approval |
| D2 | `25ba3af` is not on `main` | Same PR |
| D3 | `docs/oracle-cloud.md` is referenced but missing | Me |
| D4 | `smoke-test.sh` is not committed | Me, with your approval |
| D5 | Production builds images **on the VM from source**: no registry, no immutable SHA tags. Ten Maven and Node builds on 2 OCPUs is slow, and what is tested is not byte-identical to what is deployed | Me: CI builds multi-arch images and pushes them to GHCR with SHA tags |
| D6 | No Oracle VM (A1 capacity is often unavailable) | **You**: account and capacity |
| D7 | No GitHub `production` environment, secrets or variables | **You**: repository settings |
| D8 | No backups. `postgres-data` and `opensearch-data` are Docker volumes with no dump or restore procedure | Me: `pg_dump` cron, restore runbook, restore test |
| D9 | ARM64 image check has not been run | Me, when Docker is up |

#### F18 · The Helm chart is a sketch
- **Exists:** probes, resource limits and `securityContext` are present in `services.yaml`, which is good.
- **Missing:**
  - Replicas are hard-coded to 1 everywhere.
  - No NetworkPolicy, PodDisruptionBudget, HPA or Ingress.
  - Image tags are `latest`.
  - Dependencies are single-replica Deployments, not StatefulSets.
- **Statement:** the chart **does not provide high availability**, and the docs must say so.
- **Size:** M. **When:** Phase 6.

### 4.6 Testing gaps
- There is no test that runs **2 detection instances** against one topic, which is exactly the F1 scenario. This test will be written first and should fail, demonstrating the bug, before the fix.
- There are no frontend unit tests; one Playwright spec covers the console.
- There are no load tests, so there are no performance numbers yet. **None will be quoted until measured.**

## 5. What is already good (keep it)

The following are already implemented and correct, and they are worth explaining in interviews:
- **Ingestion:** a transactional outbox with `FOR UPDATE SKIP LOCKED`, which makes the relay safe to run on several instances (`OutboxRepository.java:33-43`).
- **Idempotent consumers:** deterministic alert IDs and `ON CONFLICT DO NOTHING` writes.
- **Dead-letter topics:** poison records go to a DLT, using a shared error handler in `common`.
- **Database indexes:** composite `(filter, time DESC)` indexes on events, alerts, incidents and audit.
- **Gateway:** JWT audience validation, RBAC per path, a 2 MB request limit, and actuator lockdown.
- **Production network:** only Caddy publishes ports, and admin interfaces are reachable only through SSH tunnels.
- **Supply chain:** CI with Testcontainers, Playwright, a secret scan, Trivy, CodeQL, and actions pinned by SHA.
