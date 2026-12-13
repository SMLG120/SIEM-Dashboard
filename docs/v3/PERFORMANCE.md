# Performance measurements

Numbers here are measured, never estimated. Each section says what was run, on what, and what it does not cover.

## How to reproduce

```bash
scripts/load-test.sh seed                      # synthetic volume (local stacks only)
scripts/load-test.sh run paging 30             # alert-search pages 0, 100, 1000, 3000
scripts/load-test.sh run dashboard 20 60s      # 20 dashboard refreshes/s for 60 s
```

- **Volume** (`infrastructure/load/seed-volume.sql`): 200,000 alerts over 90 days (85% resolved, 20 rules with a skewed frequency), 1,000,000 events over 30 days, 5,000 incidents. Seeded rows are marked (`seed-` IDs, category `LOAD_SEED`).
- **Load** (`infrastructure/load/dashboard.js`, k6 0.57):
  - One "dashboard refresh" is the 5 GETs an open dashboard tab sends every 10 s: `/api/alerts`, `/api/alerts/summary`, `/api/events`, `/api/detection/summary`, `/api/incidents`. So 5 refreshes/s ≈ 50 open tabs.
  - k6 runs on the Compose network and calls the services directly with a real Keycloak JWT. Going through the gateway would mostly measure its per-user rate limiter (20 req/s).
- **Query statistics:** `pg_stat_statements` (enabled in Compose; reset before the runs).

## Baseline · 2026-12-12 · before Phase 3 (code at `feat/v3-phase1`)

**Machine:**
- Development Mac, Docker Desktop with 10 CPUs and 7.75 GiB, shared by the whole stack and k6.
- Service containers are limited to 448 MiB with SerialGC.
- Not the Oracle A1 host.

**Alert-search pages** (size 50, 30 requests each, one at a time):

| Page | p50 | p95 | p99 |
|---|---|---|---|
| 0 | 12.6 ms | 18.8 ms | 64.2 ms |
| 100 | 16.9 ms | 27.3 ms | 59.1 ms |
| 1000 | 53.4 ms | 80.1 ms | 113.8 ms |
| 3000 | 138.8 ms | 159.0 ms | 196.8 ms |

**Dashboard refreshes** (60 s each, latency p50 / p95 / p99 in ms):

| Rate | Tabs ≈ | `alerts_summary` | `alerts` | `events` | `incidents` | `detection_summary` | Dropped iterations |
|---|---|---|---|---|---|---|---|
| 5/s | 50 | 73 / 147 / 480 | 20 / 62 / 178 | 7 / 28 / 85 | 7 / 32 / 86 | 5 / 17 / 88 | 0 |
| 20/s | 200 | 191 / 829 / 1,299 | 43 / 444 / 1,039 | 10 / 55 / 172 | 10 / 68 / 350 | 5 / 31 / 94 | 0 |
| 40/s | 400 | 9,451 / 16,599 / 20,034 | 9,669 / 16,715 / 20,914 | 11 / 47 / 102 | 10 / 43 / 100 | 4 / 22 / 57 | 598 |

All requests succeeded (0% errors). At 40/s alert-service saturates: requests queue, latency reaches seconds, and k6 could not start 598 of the 2,400 planned refreshes. The other services stay in the tens of milliseconds.

**Where the database time went** (`pg_stat_statements`, all runs above):

| Query | Calls | Mean | Share of DB time |
|---|---|---|---|
| Top 10 rules: `GROUP BY rule_id` over all alerts | 3,304 | 117.2 ms | 37% |
| Open alerts by severity: `WHERE status <> 'RESOLVED' GROUP BY severity` | 3,304 | 83.3 ms | 26% |
| Alerts by status: `GROUP BY status` | 3,304 | 69.8 ms | 22% |
| `SELECT COUNT(*) FROM siem_alert` (summary total, every search page) | 3,424 | 33.3 ms | 11% |
| Everything else (lists, pages, outbox polling) | | | 4% |

**Reading:**
- 96% of the database time is the four whole-table aggregates behind `/api/alerts/summary`, recomputed for every tab every 10 s. Their cost grows with the table, not with the number of users looking at the result. This is the case for F12 (cache) and for computing them in one pass.
- Deep OFFSET pages cost ~10× page 0 at page 3000 (F9). That matters less than the summary here, but it grows without bound.
- The connection pool (10) never ran out: 0 pending, 0 timeouts.

**Not covered:** writes under load, the gateway path, the Oracle A1 host, more than one instance per service.

## F9 · keyset pagination · 2026-12-12

Same machine, same seeded volume, same method as the baseline. `scripts/load-test.sh run paging 30` now times each depth two ways: by page number (`?page=`, OFFSET, still supported for older clients) and by cursor (`?cursor=`, keyset). Each depth's cursor is fetched once in k6's `setup()`, outside the timed requests. Sort: `created`.

| Depth (page of 50) | Baseline, `?page=` p50 / p95 | After, `?page=` p50 / p95 | After, `?cursor=` p50 / p95 |
|---|---|---|---|
| 0 | 12.6 / 18.8 ms | 2.5 / 4.5 ms | 2.3 / 4.8 ms |
| 100 | 16.9 / 27.3 ms | 6.0 / 12.9 ms | 2.6 / 6.9 ms |
| 1000 | 53.4 / 80.1 ms | 33.0 / 46.2 ms | 3.1 / 6.1 ms |
| 3000 | 138.8 / 159.0 ms | 96.1 / 128.4 ms | 3.3 / 4.3 ms |

**Reading:**
- A cursor page costs the same at any depth (index range scan on `(created_at DESC, id DESC)`).
- OFFSET pages still grow with depth. They got cheaper only because `total` now stops counting at 10,000 (`totalExact: false` past that); before, every page ran a full `COUNT(*)` (33 ms at 200k rows).
- The severity sort (the UI's default) uses the new expression index too: `EXPLAIN ANALYZE` of a deep page with the default status filter shows `Index Scan using idx_alert_severity_rank`, 5.3 ms.

**Dashboard after F9** (one 60 s run each; p50 / p95 ms):

| Rate | `alerts_summary` | `alerts` | Dropped |
|---|---|---|---|
| 20/s | 146 / 1,659 | 17 / 680 | 3 |
| 40/s | 8,503 / 15,447 | 7,694 / 13,730 | 482 |

- F9 does not fix the dashboard and was not expected to: the bottleneck is the summary aggregates (F12).
- The legacy `/api/alerts` list no longer runs `COUNT(*)` at all (it discarded it), so its p50 fell from 43 to 17 ms at 20/s. Its tail is still set by queueing behind the summary.
- **Run-to-run variance on this shared machine is large.** The summary's p95 at 20/s went from 829 to 1,659 ms with unchanged summary code. Single runs are only good for differences of several times, which is what the paging results show.

## Pipeline throughput baseline (before F10) · 2026-12-12

`SIEM_COMPOSE="docker compose -p <project>" infrastructure/load/drain.sh 50000` produces 50,000 events straight onto `siem.events` and times each consumer group's drain (lag back to 0, sampled every ~2–4 s). Events are `DNS_QUERY`/`INFO` from private addresses, so no rule or indicator fires: this measures reading, evaluating and writing, not alerting. Same machine as above.

| Consumer group | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| `search-service-events` (one OpenSearch `PUT /_doc` per event) | ~220 events/s (sampled roughly) | 485 events/s (103.1 s) | 440 events/s (113.6 s) |
| `detection-service` (stage 1) | drained before the first sample | ≥ 5,814 events/s (≤ 8.6 s) | ≥ 7,246 events/s (≤ 6.9 s) |
| `threat-intelligence-service` | — | 2,283 events/s (21.9 s) | 1,684 events/s (29.7 s) |

**Reading:**
- search-service is ~10× slower than any other consumer, and slower than the ingestion relay can now publish (16,000+/s after F8). OpenSearch indexing is the pipeline's bottleneck: F10.
- Run 1 ran on an almost empty index and is the outlier. Runs 2 and 3 agree within 10%.
- OpenSearch used 848 MiB of its 1 GiB container afterwards, with 200,021 documents in `siem-events`.

## F12 · in-process alert-summary cache (ADR-016) · 2026-12-12

Same machine, volume and method. The summary is cached for 5 s ± 1 s with single-flight, evicted after any commit that adds an alert or changes a status. Runs taken on a warm JVM (the first run after a rebuild had JIT-cold tails on every service). Latency p50 / p95 / p99 in ms:

| Rate | `alerts_summary` before → after | `alerts` before → after | Dropped before → after |
|---|---|---|---|
| 20/s | 191 / 829 / 1,299 → **1.7 / 4.6 / 34** | 43 / 444 / 1,039 → 7.6 / 15.8 / 32 | 0 → 0 |
| 40/s | 9,451 / 16,599 / 20,034 → **1.1 / 12.3 / 624** | 9,669 / 16,715 / 20,914 → 5.2 / 29.4 / 833 | 598 → 35 |
| 80/s | not attempted (saturated at 40/s) | 4.5 / 31.6 / 1,275 (first run after rebuild) | 36 |

At 80/s the summary measured 0.9 / 8.5 / 547 ms, in the first run after the rebuild.

- **Database time:** across the 20/40/80 runs (~3 minutes, ~8,200 summary requests) the summary was computed **35 times**, once per TTL. Cache counters: 7,728 hits, 423 stale (served the previous value while another request recomputed), 35 misses, 0 fallbacks. The four aggregates went from 96% of database time to ~19%. The largest share is now the plain list queries (alerts, events, incidents), at ~2 ms each.
- **Capacity:** alert-service no longer saturates at 40 refreshes/s (≈ 400 tabs). It sustained 80/s (≈ 800 tabs, ~400 requests/s across the five services) with p95 under 35 ms on every endpoint.
- **Tails:** the p99 spikes at 40/s appear on every service equally, including uncached ones that did not change. They come from the shared machine (k6 plus 15 containers on one Docker Desktop), not from alert-service.
- **Freshness:** the summary can lag a write by at most the time until the next request after its commit. A value computed while a write commits is not kept as fresh.

## F10 · bulk indexing and monthly indices (ADR-017) · 2026-12-12

Same `drain.sh 50000` method, two runs, after search-service switched to batch listeners with one `_bulk` request per poll (up to 500 records):

| Consumer group | Before (runs 2–3) | After (run 1) | After (run 2) |
|---|---|---|---|
| `search-service-events` | 440–485 events/s | **5,319 events/s** (9.4 s) | **5,263 events/s** (9.5 s) |
| `detection-service` | ≥ 5,814–7,246 | ≥ 9,615 (≤ 5.2 s) | ≥ 9,091 (≤ 5.5 s) |
| `threat-intelligence-service` | 1,684–2,283 | 3,049 (16.4 s) | 2,994 (16.7 s) |

- **About 11× on search indexing.** The new events went to `siem-events-2026.12`, created from the template (1 shard, 0 replicas, 5 s refresh) with the `siem-retention` policy attached automatically. 100,000 documents take 13.7 MB, against 27.1 MB for 200,021 in the old index.
- **Granularity:** lag is sampled every ~2 s, so drains under 10 s carry about ±20%. Detection's figures are still bounds, as before.
- **New bottleneck:** threat-intelligence-service (~3,000/s) is now the slowest consumer. Not addressed in this phase.
- **Memory afterwards:** OpenSearch 865 MiB of 1 GiB (unchanged; the heap is fixed at 512 MB), search-service 348 of 448 MiB.
