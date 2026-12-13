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
