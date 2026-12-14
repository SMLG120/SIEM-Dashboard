# SIEM V3 · Technical Roadmap

**Status:** proposed and awaiting approval. Nothing below is implemented unless it says **Done**.

**How every phase is run:**
1. A failing test (or a measurement) that shows the problem.
2. A small change that fixes it.
3. Tests passing.
4. Updated docs.
5. A report.

Each phase lands as its own PR. Nothing is merged or deployed without your approval.

## Target architecture (proposed)

```text
 Caddy ─► gateway ×N (stateless; rate limit in Redis, so it works across replicas)
              │
 ingestion ×N ─► siem.events (key: event id)
                    │
                    ▼
       detection stage 1 ×N (stateless match)
                    │  Hit, key = ruleId|groupKey
                    ▼
       siem.detection.hits (6 partitions)
                    │
                    ▼
       detection stage 2 ×≤6 (Kafka Streams; state store + changelog) ─► siem.alerts (deterministic IDs)
                                                                            │
        ┌───────────────────────────────────────────────────────────────────┤
        ▼                                     ▼                             ▼
 alert ×N (outbox → siem.audit)    incident ×N (outbox → siem.incidents)   search ×N (_bulk → siem-*-YYYY.MM)
                                                                            │
                     audit ×1 per partition (hash chain per partition) ◄────┘
 Redis: rate limit + cache-aside (dashboard, threat-intel, summaries)
 Observability: JSON logs with correlation id → Prometheus/Grafana (+ OTel in Phase 4)
```

## Phases

| Phase | Objective | Main changes | Size | Depends on | Needs from you |
|---|---|---|---|---|---|
| **0** | Audit and plan | `docs/v3/*` | Done | — | Approve this roadmap |
| **0.5** | Secure the existing work | Push `aedd110` with `smoke-test.sh`, open a PR, write `docs/oracle-cloud.md`, fast-forward local `main` | S | — | Approval to push |
| **1** | Correctness and security quick wins · **Done** (branch `feat/v3-phase1`) | F4 correlation ID through MDC, Kafka and JSON logs · F5 shared error handler · F13 graceful shutdown everywhere · F14 drop `RecentAlertStore` · F8 batched outbox and alert sends with idempotent producer (benchmark before and after) | M | 0.5 | — |
| **2** | Distributed detection and audit integrity · **Done** (PRs #6–#9 and the consumer-lag branch; not yet verified on the live stack) | ADR-007 two-stage detection (multi-instance test first) · ADR-008 shared outbox · ADR-009 hash chain and `/api/audit/verify` · ADR-010 `schemaVersion` · consumer-lag metrics (`siem_kafka_consumer_lag`) | L | 1 | Approve ADR-007 |
| **3** | Data performance · **Done** (branch `feat/v3-phase3`; results in `docs/v3/PERFORMANCE.md`) | F9 keyset pagination · F10 OpenSearch `_bulk`, templates, monthly indices, ISM (90 days; `search_after` deferred) · F12 summary cache with jitter, single-flight and metrics (in-process per ADR-016, not Redis) · `pg_stat_statements` · first load-test baseline (k6) | L | 2 | — |
| **4** | Observability · **Done** (branch `feat/v3-phase4`; OTel measured, production pending decision) | Grafana dashboards (Kafka lag, detection latency, API, DB, cache) · SLOs · alert rules · optional OpenTelemetry (ADR-011) · backups with a tested restore | M | 3 | Approve OTel RAM cost |
| **5** | SOC features · **Done** (branch `feat/v3-phase5`; AI assistant verified with a stub API only) | Attack graph · MITRE ATT&CK coverage · forensic timeline · rule playground with replay · geo map of alert sources (GeoLite2 optional) · explainable UEBA · evidence-grounded AI assistant (Claude, off without a key) | L (each M) | 2–4 | MaxMind licence key; Anthropic API key to turn the assistant on |
| **6** | Horizontal scaling | Helm: configurable replicas, StatefulSets, PDB, HPA, NetworkPolicy, Ingress, SHA tags · multi-replica Compose test | M | 2 | — |
| **7** | Deployment | ADR-015 multi-arch images on GHCR · ARM64 verification · Oracle A1 deploy · backups · public smoke test | M | 0.5, 4 | Oracle VM, GitHub `production` env, secrets |
| **8** | Prove it | Load tests with documented hardware · README with measured numbers · architecture diagrams · demo script | M | all | — |

## Why this order

- **Correctness before features.** An attack graph built on a detector that can miss attacks is a liability in an interview. Phase 2 fixes the one bug that would undermine everything else.
- **Measure before optimising.** Phase 3 starts by benchmarking, so the README can quote real before-and-after numbers.
- **Features (Phase 5) come after observability (Phase 4).** The SOC overview should show real lag and latency, not decorative charts.
- **Deployment (Phase 7)** can move earlier if you want a live URL sooner: Phase 0.5 plus Phase 7 work on today's v2 code. The trade-off is that the first live version would still carry F1.

## Not planned (and why)

| Item | Reason |
|---|---|
| Schema Registry | No external producers yet (ADR-010) |
| Database sharding | No measured need (ADR-012) |
| Multi-tenancy | Out of scope for a single-organisation SOC (ADR-013) |
| Multi-node Kafka or OpenSearch on the A1 VM | One VM cannot provide real high availability; replicas there only add overhead |
| Full Clean-Architecture rewrite of every service | Layers are introduced only where code is touched (F15) |

## Remaining Phase 0 documents
- `SCALING_GUIDE.md`, `SECURITY_MODEL.md` and `DEPLOYMENT.md` (V3 versions) will be written with the phases that change their subject (2, 4 and 7), so they describe real behaviour rather than plans.
- Today's behaviour is already documented in `docs/security.md`, `docs/threat-model.md`, `docs/production.md` and `docs/deployment.md`.
