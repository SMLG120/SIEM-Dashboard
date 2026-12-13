-- Per-query statistics (calls, total and mean time, rows) for finding slow queries (V3 Phase 3).
-- Needs shared_preload_libraries=pg_stat_statements (set in docker-compose.yml). Idempotent: runs on
-- first initialisation of a volume, and deploy.sh runs it again for volumes created before this file.
-- Read with:  SELECT calls, round(mean_exec_time::numeric, 2) AS mean_ms, query
--             FROM pg_stat_statements ORDER BY total_exec_time DESC LIMIT 20;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
