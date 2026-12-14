# Operations Guide

Verification steps and fixes for the local Docker Compose stack. See [deployment.md](deployment.md) for ports and configuration.

## PostgreSQL Persistence

PostgreSQL is the system of record. Each service applies its own versioned Flyway migrations from `db/migration/<service>`. Every service tracks them in its own history table (`flyway_history_<service>`), with baseline version 0, so v1 databases are adopted in place.

| Table | Owner | Data |
|-------|-------|------|
| `siem_event`, `siem_outbox` | ingestion | Events (with `attributes` JSON) and the transactional outbox |
| `siem_alert`, `siem_alert_note`, `siem_alert_history`, `siem_alert_outbox` | alert | Alerts with rule version, ATT&CK and evidence; notes; append-only workflow history; outbox for `siem.audit` |
| `siem_incident`, `siem_incident_alert`, `siem_incident_outbox` | incident | Incidents (timeline and notes in `payload`) and alert links; outbox for `siem.incidents` |
| `siem_indicator`, `siem_sighting` | threat-intelligence | Analyst/demo indicators and the events that matched them |
| `siem_audit_log`, `siem_audit_chain_head`, `siem_audit_chain_start` | audit | Append-only, hash-chained audit trail; the latest link of each chain; where chaining started |

APIs read straight from PostgreSQL, so lists survive restarts. Detection's correlation state is restored from its Kafka changelog topic (`detection-correlation-correlation-groups-changelog`) on restart; only its small recent-alert window is in memory.

**Upgrading a v1 database:** start the v2 services against the existing volume. The migrations add columns, tables and indexes without rewriting data. Incident links are backfilled from each incident's `payload`. This was verified on a copy of a v1 database: all 76 events, 64 alerts and 24 incidents were preserved, and 64 links were backfilled. For production, also run `infrastructure/postgres/adopt-app-role.sql` once to move table ownership to the least-privilege `siem_service` role (see [production.md](production.md)).

## Verification Checklist

- `http://localhost:15173` opens the SOC dashboard.
- Sign in as `admin` with `SIEM_DEMO_PASSWORD`.
- `http://localhost:18080/actuator/health` returns gateway health; `GET /api/events` returns `401` without a token.
- After `scripts/ingest-demo-events.sh`: `GET /api/events`, `/api/detection/summary`, `/api/rules`, `/api/alerts`, and `/api/incidents` return data.
- PostgreSQL persistence: restart a service (e.g. `docker compose restart alert-service`). Alerts and incidents remain listed.
- v2 scenario: `scripts/ingest-demo-events.sh sample-data/v2-attack-scenario.json`. `GET /api/alerts/search?ruleId=SIEM-1009` then returns an alert, and so does each of `SIEM-1008`…`SIEM-1018` except `SIEM-1013`, and `GET /api/threat-intel/sightings` lists matches.
- Audit: as a manager, disable and re-enable a rule. `GET /api/audit/events?resourceType=RULE` shows both changes with your username, and `GET /api/audit/verify` returns `"valid": true`.
- Dead letters: `<topic>.DLT` topics stay empty during normal operation. A message there is a poison record worth inspecting: the `siem-dlt-reason` header says why (e.g. `SerializationException: Record on siem.alerts breaks the SiemAlert contract: ruleId is required`), and the value is the original payload, so it can be fixed and re-published to the source topic.
- Schema versions: `siem_kafka_newer_schema_records_total` above zero means a producer was deployed ahead of a consumer. Records are still processed using the fields the consumer knows; upgrade the consumer.
- Alert workflow endpoints return `200`: `/api/alerts/{id}/acknowledge|investigate|resolve|reopen|assign|notes`, `/api/alerts/{id}/workflow`.
- Incident endpoints return `200`: `GET /api/incidents`, `GET /api/incidents/{id}`, `PATCH`, `POST /{id}/notes`, `POST /{id}/alerts`.
- `http://localhost:18090` (Kafka UI, `docker compose --profile tools up -d kafka-ui`) shows topics `siem.events`, `siem.alerts`, `siem.incidents`, `siem.rules`, `siem.audit` and the `*.DLT` topics.
- Rate limiting: burst a routed endpoint (e.g. 60 parallel `GET /api/detection/summary`) and confirm the excess returns `429` with `X-RateLimit-*` headers (default replenish 20/s, burst 40; override via `SIEM_RATE_LIMIT_REPLENISH` / `SIEM_RATE_LIMIT_BURST`).
- Rule updates: `POST /api/rules/{id}/disable` flips the rule to `enabled:false` in `GET /api/rules`; unknown id → `404`, bad severity → `400`.
- Search: after ingest, `GET /api/search/summary` returns `eventsCount`/`alertsCount` plus `eventsBySeverity`/`alertsBySeverity` buckets; `GET /api/search/events?q=ransomware` returns matches; `http://localhost:19200/_cat/indices` shows `siem-events` and `siem-alerts`.
- Observability: `http://localhost:19090/targets` shows all 9 services `up`; `http://localhost:13000` opens the provisioned "SIEM Overview" Grafana dashboard (sign in with `GF_SECURITY_ADMIN_*`).
- `http://localhost:18088` opens Keycloak; PostgreSQL, Redis, Kafka, and OpenSearch report healthy.
- Injected rows survive restarts: `docker exec -it siem_dashboard-postgres-1 psql -U siem_app -d siem -c "SELECT COUNT(*) FROM siem_event"` matches the number of ingested events.

## Backups (V3 Phase 4)

**What is backed up:**
- Every PostgreSQL application database, plus roles. That is `siem`, and in production also `keycloak` (realm, users, sessions).
- PostgreSQL is the system of record: alerts, incidents, the hash-chained audit log, stored events, threat indicators, and every outbox holding messages not yet sent to Kafka.

**What is not backed up, and what losing it means:**
- **Kafka.** Messages already consumed are in PostgreSQL. Alert, incident and audit messages not yet published are safe in the outboxes. Events accepted but not yet consumed by detection would be lost. Ingestion writes events to `siem_event` first, but there is no tool yet to replay them into Kafka.
- **OpenSearch.** It is a search copy of events and alerts, so nothing is lost for good. But there is no reindex tool yet: after losing the volume, search covers only new data until one is written.
- **Prometheus and Grafana data.** Metrics history only; dashboards are provisioned from the repository.

**Take a backup** (repository root, on the host):
```bash
SIEM_COMPOSE="docker compose -f docker-compose.yml -f docker-compose.prod.yml -f docker-compose.oracle.yml" \
SIEM_BACKUP_DIR=/var/backups/siem infrastructure/backup/backup.sh
```
- **What it writes:** `siem-pg-<UTC time>/` holding the dumps, the roles, a manifest and SHA-256 sums. A backup appears only once complete.
- **Retention:** it deletes its own backups older than `SIEM_BACKUP_KEEP_DAYS` (14). It never touches other files in that directory.
- **Sensitivity:** the files hold all SIEM data and password hashes. The directory is private to the user who ran it. Keep it off the Docker volume, and ideally copy it off the machine.

**Prove it restores** (run after every change to the schema, and regularly):
```bash
SIEM_COMPOSE="..." infrastructure/backup/restore-test.sh            # newest backup in SIEM_BACKUP_DIR
```
- **Where it restores:** into a throwaway container with no network. It never touches the running stack.
- **What it checks:** checksums, roles, every database, Flyway history, and row counts against live. The audit tables are also compared by content.
- **It must fail on damage, and does:** a damaged file or archive fails the drill.
- **Measured on the verify stack:** a 500 MB database (1.2 M rows) backs up in 6–7 s to 35 MB and restores in 15 s.

**Real restore after losing the database** (deliberate and destructive; read twice):
1. Stop the Spring services so nothing writes: `docker compose stop` (everything except `postgres`).
2. Restore into the running `postgres` container. For each database in the backup's `MANIFEST`:
   - recreate it empty (`dropdb` / `createdb` as `$POSTGRES_USER`);
   - then `pg_restore -d <db> --exit-on-error < <db>.dump`.
   - On a fresh volume, load `globals.sql` first.
3. Start the stack. Flyway sees the restored history and applies only newer migrations.
4. Check `GET /api/audit/verify`: the chain should be valid.

**Schedule (servers deployed with `deploy.sh`):**
- **Timers:** systemd user timers of the `siem` user run `backup.sh` daily at 03:30 UTC into `/var/backups/siem` (14 days kept). They run the restore drill every Sunday at 04:30 UTC.
- **Installation:** `deploy.sh` installs and enables them on every deploy.
- **New servers:** the bootstrap scripts prepare them (lingering, so timers run without a login, and the backup directory).
- **Servers bootstrapped before Phase 4 (the current Oracle host)** need this once:
  `ssh ubuntu@<ip> 'sudo loginctl enable-linger siem && sudo install -d -o siem -g siem -m 700 /var/backups/siem'`. The next deploy then enables the timers. Until then, `deploy.sh` prints this command as a warning.
- **Check on the host:**
  - `systemctl --user list-timers 'siem-*'`
  - `journalctl --user -u siem-backup -u siem-restore-drill -n 50` (as `siem`)
  - `ls /var/backups/siem`

**Gaps:**
- **No off-machine copy.** It was decided against for now, so losing the VM's disk loses the backups too.
- **A failing backup raises no alert.** The result is only in the journal. Exposing "last successful backup" to Prometheus (e.g. a node_exporter textfile) would close this.

## Geo map (V3 Phase 5)

The Geo Map page places alert source IPs using MaxMind's free **GeoLite2 City** database. The database is optional. Without it the map shows every public IP as "location unknown" and says why; nothing else is affected.

To install it:

1. Create a free account at https://www.maxmind.com/en/geolite2/signup and a licence key under *Manage License Keys*.
2. Put `MAXMIND_ACCOUNT_ID=…` and `MAXMIND_LICENSE_KEY=…` in `.env` (or export them).
3. Run `infrastructure/geoip/fetch-geolite2.sh`. It verifies the SHA-256 and swaps the file in atomically. threat-intelligence-service rechecks the file at most once a minute and loads a new or changed database **without a restart** (verified: picked up 50 s after install).

Details:

- **Location:** the file is `infrastructure/geoip/data/GeoLite2-City.mmdb`, or `$SIEM_GEOIP_DIR`. It is mounted read-only into threat-intelligence-service only, and it is gitignored. `deploy.sh` protects it from the `rsync --delete`, so a deploy does not remove it. On the server, run the script in `/opt/siem`.
- **Memory:** the database (~60 MB) is memory-mapped rather than loaded onto the heap.
- **Licence obligations (GeoLite2 EULA):** the console shows the required attribution. MaxMind updates the data twice a week and requires outdated copies to be replaced within 30 days, so run the script at least weekly (a timer for it is not installed yet).
- **Accuracy:** locations are approximate (each result has an accuracy radius). They show where an address is registered or routed, which proxies, VPNs and cloud egress hide. Internal addresses are never looked up.

## AI assistant (V3 Phase 5)

Off by default. To turn it on, put an Anthropic API key in `.env` (never in Git) and recreate alert-service:

```bash
ANTHROPIC_API_KEY=sk-ant-...            # in .env
# SIEM_ASSISTANT_MODEL=claude-sonnet-5-5 # optional override
docker compose up -d alert-service
```

What turning it on means:
- **Data leaves the deployment.** Each question, and the alerts and events the assistant reads to answer it (IPs, user names, hosts, event messages, analyst notes on the alert), are sent to `api.anthropic.com`. The host needs outbound HTTPS to it. `records sent` in the audit entry says how many records one question shared.
- **Every question is audited** in the central audit log: action `ASSISTANT_QUERY`, resource type `ASSISTANT`, with the asker, the tools used and the first 300 characters of the question.
- **Read-only.** The tools are fixed, parameterised queries with time and row limits; the assistant cannot change alerts or run its own SQL. Event messages can contain attacker-written text: the prompt marks them as untrusted data, and citations let an analyst check every claim. A citation to an ID no tool returned is flagged *unverified* in the console.
- **Cost control.** 30 questions per user per hour (`SIEM_ASSISTANT_PER_USER_PER_HOUR`), 4 at once, at most 8 model calls per question, effort `medium`, and the system prompt and tools are prompt-cached. The token use of each answer is shown under it.
- **Refusals.** Requests go out with Anthropic's server-side refusal fallback (`fallbacks: "default"`), because attack data can trip the model's safety classifiers; if the fallback also declines, the console says so instead of showing an answer.

To turn it off again, empty `ANTHROPIC_API_KEY` and recreate alert-service.

## Performance tooling

- **Slow queries:** `pg_stat_statements` is enabled. Top statements by total time:
  `docker compose exec postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT calls, round(mean_exec_time::numeric,1) AS mean_ms, left(query,100) FROM pg_stat_statements ORDER BY total_exec_time DESC LIMIT 10"'`
- **Alert-summary cache (ADR-016):** `siem_cache_requests_total{cache="alert_summary"}` by `result` (hit, miss, stale, fallback) and `siem_cache_compute_seconds`. A rising `fallback` count means the summary query is failing and the previous value is being served. `SIEM_ALERTS_SUMMARY_CACHE_TTL=0` turns the cache off.
- **Search index lifecycle (ADR-017):**
  - Events and alerts are written to monthly indices (`siem-events-YYYY.MM`). ISM deletes each one 121 days after creation, so every document stays searchable for at least 90 days. Change this with `SIEM_SEARCH_RETENTION_DAYS`; it applies to indices created afterwards.
  - Check: `curl -s localhost:9200/_plugins/_ism/explain/siem-*`.
  - The pre-V3 `siem-events` / `siem-alerts` indices are still searched, but nothing deletes them. Once they're older than the retention period, an operator may drop them: `curl -XDELETE localhost:9200/siem-events`. **This is irreversible**, so check `_cat/indices` first. PostgreSQL still holds every event and alert.
- **Load tests** (local stacks only; they insert synthetic data): `scripts/load-test.sh` and `infrastructure/load/drain.sh`; method and results in `docs/v3/PERFORMANCE.md`.

## Following one request through the logs

Every log line written while handling a request, or a Kafka record that request caused, carries its correlation ID: in brackets after the thread name in text logs, or as the `correlationId` field in JSON logs. The ID is the `X-Correlation-Id` response header, and the `correlationId` member of any error body.

```bash
id=<X-Correlation-Id from the response>
docker compose logs --no-log-prefix api-gateway ingestion-service detection-service alert-service incident-service audit-service | grep "$id"
```

Logs are plain text by default (readable in `docker logs`). For a log collector, set `LOGGING_STRUCTURED_FORMAT_CONSOLE=ecs` on the services to get one JSON object per line (Elastic Common Schema); the Helm chart does this by default (`logFormat: ecs`).

## Troubleshooting

**Replaying a topic.** Consumers commit offsets, so a restarted service receives only new messages. Every consumer is idempotent, so replaying is safe. To reprocess, reset the consumer group's offsets while the services are stopped:

```bash
docker compose stop alert-service incident-service
docker exec siem_dashboard-kafka-1 /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server localhost:9092 --group alert-service --reset-offsets --to-earliest --all-topics --execute
docker exec siem_dashboard-kafka-1 /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server localhost:9092 --group incident-service --reset-offsets --to-earliest --all-topics --execute
docker compose start alert-service incident-service
```

**`@PathVariable` mappings return HTTP 400.** The root `pom.xml` must keep `<maven.compiler.parameters>true</maven.compiler.parameters>` (there is no `spring-boot-starter-parent`), otherwise Spring cannot resolve parameter names.

**Kafka consumer sees no messages.** Kafka YAML must be nested under `spring.kafka.*`; a root-level `kafka:` block is silently ignored and consumers fall back to `localhost:9092`. Compose overrides `KAFKA_BOOTSTRAP_SERVERS` to `kafka:9092` at runtime.

**Tests crash mocking `KafkaTemplate`.** On JDK 27, Byte Buddy cannot proxy `KafkaTemplate`; tests subclass it and override `send()` instead of using Mockito.

**Gateway returns `500` on every routed request.** A `RequestRateLimiter` default filter must use the explicit `name`/`args` form with `redis-rate-limiter.replenishRate` / `redis-rate-limiter.burstCapacity`. The shortcut form (`RequestRateLimiter=replenishRate=${...:20},…`) binds the raw placeholder string and fails at runtime with `No Configuration found for route … or defaultFilters`.

**No `429`s under a burst.** The rate limiter applies to *routed* requests only — the gateway's own `/actuator/*` endpoints bypass it. Also confirm Redis is healthy (`docker compose ps redis`) and the key resolver is finding your principal (anonymous clients share the `anonymous` bucket).

**Prometheus targets are `down`.** Scraping needs `/actuator/prometheus` to be `permitAll` in each service `SecurityConfig` (401 responses mark targets down). The bundled `prometheus.yml` also relabels `job` into an `application` label so the Grafana dashboard panels resolve.

**Search returns empty results or empty severity bars.** The search service creates explicit mappings at startup (`dynamic: false`; text fields have a `.keyword` sub-field used for aggregations). Indices auto-created by v1 have dynamic mappings and still work. Queries use `simple_query_string`: use `ransom*` for a prefix match. Check that documents landed with `curl localhost:19200/_cat/indices`. If OpenSearch is down, search endpoints return `503` and indexing retries, then dead-letters.

**Rule change returns `503`.** The detection service publishes the change to Kafka *before* applying it, so it is never applied on only one instance. Check that Kafka is healthy and retry.

**A consumer is falling behind.** Query `max by (group, topic, partition) (siem_kafka_consumer_lag)` in Prometheus. Steady lag near zero is normal. Lag that keeps rising on one partition while others stay flat usually means a record is being retried (look for `Sending record ... to ...DLT` in that service's log a few seconds later). Rising lag on every partition means the service is too slow or stuck: check its CPU and the database. If `siem_kafka_consumer_lag_last_success_timestamp_seconds` stops advancing, the service can't reach Kafka and the lag numbers are stale.

**Audit log is missing an alert or incident change.** Both services queue audit messages in an outbox table that commits with the change (ADR-008), so a missing entry means it is still pending, not lost. Check `siem_outbox_pending{outbox="siem_alert_outbox"}` (or `siem_incident_outbox`) and `siem_outbox_oldest_pending_seconds` on the service's `/actuator/prometheus`; the row's `last_error` column says why Kafka refused it. Entries are delivered once Kafka accepts them. The authoritative copy is still `GET /api/alerts/{id}/history` or the incident timeline.
