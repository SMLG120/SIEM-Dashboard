# API

All domain routes require a Keycloak-issued bearer token. The API Gateway performs route-level RBAC and every downstream service re-validates the JWT and applies its own role checks.

## Roles

- `ADMIN`: full administrative access.
- `SOC_MANAGER`: event writes plus alert, incident, rule, threat-intel, and audit workflows.
- `SECURITY_ANALYST`: event and alert investigation workflows, including event ingestion.
- `VIEWER`: read-only (`GET`) access to events, alerts, incidents, rules, detection, search and threat intel. No writes, and no access to the audit log.

Every error, from the gateway or any service, is RFC 9457 problem details (`application/problem+json`: `title`, `status`, `detail`, `instance`, plus `correlationId`). A `5xx` never includes the cause, which is logged with the same correlation ID instead. Every response carries `X-Correlation-Id`. Request bodies over 2 MB return `413`.

## Actuator

- `GET /actuator/health`, `GET /actuator/info`, `GET /actuator/prometheus` are public for orchestration checks and metrics scraping.
- All other actuator endpoints are not exposed (the gateway denies `/actuator/**`).

## Rate Limiting

Routed requests through the gateway are metered by a Redis token bucket (per-user, default 20 req/s with burst 40; `SIEM_RATE_LIMIT_REPLENISH` / `SIEM_RATE_LIMIT_BURST`). Exceeding the bucket returns `429 Too Many Requests`; every metered response includes `X-RateLimit-Replenish-Rate`, `X-RateLimit-Burst-Capacity`, `X-RateLimit-Requested-Tokens`, and `X-RateLimit-Remaining`.

## Readiness

- `GET /api/auth/internal/status`
- `GET /api/events/internal/status`
- `GET /api/detection/internal/status`
- `GET /api/alerts/internal/status`
- `GET /api/incidents/internal/status`
- `GET /api/threat-intel/internal/status`
- `GET /api/audit/internal/status`
- `GET /api/search/internal/status`

## Events

Roles: reads for `ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`, `VIEWER`; ingestion for `ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`.

- `GET /api/events` — newest-first page of events (`limit` 1–500, default 200). Filters: `severity`, `eventType`, `sourceIp`, `from`, `to`; for the forensic timeline also `ip` (source **or** destination), `userName` and `sourceHost`. All filters combine with AND. Next page: pass the last item's `timestamp` and `id` as `beforeTimestamp` and `beforeId`.
- `GET /api/events/graph?ip=&user=&host=&from=&to=&hops=1&maxEdges=150` — attack graph: entities linked by events to 1–20 seeds (repeat `ip`, `user`, `host`), `hops` 1–2 deep, `maxEdges` 10–400, window at most 30 days (`to` defaults to now). Edges: `NETWORK` (source IP → destination IP, with ports), `ACTED_AS` (source IP → user), `ON_HOST` (user → reporting host); each with event count, counts per event type, first and last seen. Nodes: `{ id: "ip:…", kind, value, hop, seed, events }`. `truncated` = the edge cap or the per-hop frontier (200) cut the graph. Links are correlations in the events, not proven attack steps.
- `GET /api/events/ueba/users?hours=24&baselineDays=30` — user behaviour analytics: every user active in the last `hours` (1–168; busiest 500), scored 0–100 against their own previous `baselineDays` (7–60). Each point of `score` comes from a `findings[]` entry `{ check, weight, summary, evidence }`: `NEW_SOURCE_IP` 25 and `NEW_HOST` 15 (only if the baseline had at most 5 distinct values), `NEW_EVENT_TYPE` 20, `RARE_HOURS` 15 (≥ 3 events in UTC hours holding < 2% of the baseline), `VOLUME_SPIKE` 20 and `FAILURE_SPIKE` 25 (per-day rate ≥ 3 standard deviations above the baseline daily mean; spread floored at max(1, √mean); failures need ≥ 5). Users with fewer than 50 baseline events or 7 active days get `NO_BASELINE` (weight 0) and no other checks. Cached for 5 minutes per window. Statistics, not verdicts.
- `GET /api/events/ueba/users/{user}?hours=24&baselineDays=30` — one user's score and findings plus `baselineByHour`/`windowByHour` (24 UTC hours) and `baselineDays` (`{ day, events, failures }`). Not cached.
- `GET /api/events/{id}` — a single event.
- `POST /api/events` — ingest one event. Body: `{ eventType, severity, category?, sourceIp?, sourceHost?, destinationIp?, destinationPort?, userName?, message?, attributes? }`. `attributes` is a flat string map (at most 32 keys matching `[A-Za-z0-9_.-]{1,64}`, values up to 512 characters), used by rules such as `fileHash`, `bytesOut`, `process`. Timestamp is assigned by the service.
- `POST /api/events/batch` — ingest a list of events.

## Rules

Roles: reads for `ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`, `VIEWER`; writes for `ADMIN`, `SOC_MANAGER`.

- `GET /api/rules` — packaged detection rules.
- `GET /api/rules/{id}` — a single rule.
- `POST /api/rules/{id}/enable` / `POST /api/rules/{id}/disable` — toggle a rule live across all detection instances (published to the `siem.rules` topic).
- `POST /api/rules/{id}/severity` — body `{ "severity": "LOW"|"MEDIUM"|"HIGH"|"CRITICAL" }`; applies live. Writes restricted to `ADMIN`, `SOC_MANAGER`; unknown rule → `404`, invalid severity → `400`, Kafka unavailable → `503` (the change is not applied).
- `GET /api/rules/{id}/history` — runtime changes to the rule (`action`, `severity`, `actor`, `changedAt`, `resultingVersion`).
- `POST /api/rules/test` — sandbox (`ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`). Body `{ ruleId, events? }`: replays up to 500 events through the rule in an isolated engine and returns the alerts (with evidence) that would fire. Omit `events` to verify the packaged examples (`examplesPassed`, `checks`). Nothing is published or stored.
- `POST /api/rules/replay` — rule playground (`ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`). Body `{ ruleId | rule, events, compareWithLive? }` with 1–5,000 events (and under the gateway's 2 MB request limit; larger bodies get `413`). Runs the rule over the events in event-time order in an isolated engine and returns `{ eventsReplayed, from, to, eventsMatchingCondition, alertCount, alerts: [{ alert, firedAt, triggerEventId }] (first 500), topGroups, comparison? }`. With a draft `rule` and `compareWithLive`, the live rule of the same ID runs on the same events and `comparison` lists alerts only the draft raises, alerts only the live rule raises (what the change would lose), and how many both raise. Alerts count as the same when their group and first evidence event match, not by alert ID: a lower threshold fires earlier in the same burst, and live detection fires on the hit that *arrives* Nth, which across Kafka partitions need not be the Nth by timestamp. The console fetches the events from `GET /api/events` with the analyst's own token; detection never reads the event store. Nothing is published or stored.

Each rule includes `version`, `type` (`SINGLE`/`THRESHOLD`/`SEQUENCE`), `condition`, `threshold?`, `sequence?`, `suppressionSeconds?`, `mitre[]`, `falsePositives[]` and `examples`. See [detection-rules.md](detection-rules.md).

## Detection

Roles: `ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`, `VIEWER`.

- `GET /api/detection/summary` — counters since start (`eventsEvaluated`, `alertsGenerated`, `rulesEnabled`, `rulesTotal`, `alertsByRule`, `detectionLatencyMeanMs`, `detectionLatencyP95Ms`). For the alerts themselves use the alert endpoints below, e.g. `GET /api/alerts/search?sort=created&size=10` for the newest. Latency runs from event timestamp to alert publication. The mean covers everything since start; the p95 covers a sliding window of about 2 minutes and is `0` when no alert fired in it.

### ATT&CK coverage

- `GET /api/detection/mitre/coverage` — the MITRE ATT&CK Enterprise matrix (version pinned in `attackVersion`, generated by `scripts/generate-attack-catalog.py`). For each tactic, each technique carries the rules mapping it or one of its sub-techniques (`rules[].techniqueId` says which), and `active` = at least one of them is enabled. Also returns `totals`, and `problems`: rule mappings that are not a current technique under the claimed tactic. The test suite requires the packaged rules to have none.

## Alerts

Roles: reads for `ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`, `VIEWER`; status transitions for `ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`.

- `GET /api/alerts` — most recent alerts, optionally filtered by `?status=`.
- `GET /api/alerts/search?status=&severity=&ruleId=&assignedTo=&sourceIp=&from=&sort=created|severity&size=50&cursor=` — filtered, paged (`size` ≤ 200) query; `status` and `severity` may repeat. Returns `{ items, total, totalExact, page, size, nextCursor }`. For the next page pass `nextCursor` as `cursor` (opaque, tied to the sort; `null` on the last page); every page costs the same however deep. `total` is exact up to 10,000, after which `totalExact` is `false`. `page=N` (OFFSET) still works for older clients but gets slower with depth; `cursor` and `page` > 0 together are rejected with `400`.
- `GET /api/alerts/summary` — `{ total, byStatus, openBySeverity, topRules }` from the database.
- `GET /api/alerts/timeline?ip=|user=&from=&to=&limit=200` — forensic timeline: alerts whose source IP or user matches (either, if both are given) in `[from, to)`, newest first, plus the workflow history of those alerts. `from` is required; `to` defaults to now; window at most 90 days; `limit` 1–500. Returns `{ alerts, history, truncated }`, where `truncated` means more alerts exist than `limit`.
- `GET /api/alerts/entities?ip=&user=&from=&to=` — alert overlay for the attack graph: for up to 150 IPs and users (repeatable), `[{ kind, value, alerts, maxSeverity, lastAlert }]` within at most 30 days. Entities without alerts are omitted.
- `GET /api/alerts/sources?days=7&limit=200` — geo map: the source IPs with the most alerts in the last `days` (1–90), at most `limit` (1–200): `[{ kind: "ip", value, alerts, maxSeverity, lastAlert }]`.
- `GET /api/alerts/assistant/status` — `{ enabled, model, perUserPerHour }`; any role. `enabled` is false unless `ANTHROPIC_API_KEY` is set.
- `POST /api/alerts/assistant/ask` — analysts. Body `{ question (≤ 2,000 chars), alertId? }`. Claude (default `claude-sonnet-5-5`) answers using four read-only tools (`search_alerts`, `get_alert`, `search_events`, `event_stats`; ≤ 720 h, ≤ 50 alerts / 100 events per call, at most 8 model calls) and cites `[alert:ID]` / `[event:ID]`. Response `{ requestId, outcome: ANSWERED|REFUSED|INCOMPLETE, answer, citations: [{ kind, id, verified }], toolCalls: [{ name, input, rows, error }], modelCalls, model, usage, recordsSent }`; `verified` is false for any ID no tool returned in this conversation. Every question that reached the model is audited as `ASSISTANT_QUERY` (resource type `ASSISTANT`). 503 when off, 429 past 30 questions per user per hour or 4 at once, 502 if Anthropic's API fails.
- `GET /api/alerts/mitre?days=30` — alerts per ATT&CK technique over the last `days` (1–365; otherwise `400`): `[{ techniqueId, tactic, alerts, lastSeen }]`, most alerts first.
- `GET /api/alerts/{id}/history` — append-only workflow history (`action`, `fromStatus`, `toStatus`, `actor`, `detail`, `occurredAt`).
- `GET /api/alerts/{id}` — a single alert.
- `GET /api/alerts/{id}/workflow` — alert detail with `assignedTo` and `notes`.
- `POST /api/alerts/{id}/acknowledge` — move an alert from `OPEN` to `ACKNOWLEDGED`.
- `POST /api/alerts/{id}/investigate` — move an alert to `INVESTIGATING` (forbidden once `RESOLVED`).
- `POST /api/alerts/{id}/resolve` — move an alert to `RESOLVED`.
- `POST /api/alerts/{id}/reopen` — move a `RESOLVED` alert back to `OPEN`.
- `POST /api/alerts/{id}/assign` — body `{ assignedTo }`; assigns the alert to an analyst.
- `POST /api/alerts/{id}/notes` — body `{ text }`; appends an analyst note and returns it.

Alerts carry `ruleVersion`, `mitre[]` and `evidence` (`ruleType`, `matchedConditions`, `eventIds` ≤ 50, `eventCount`, `groupKey`, `windowSeconds`, `firstSeen`, `lastSeen`). Alerts from v1 have no evidence. An invalid transition returns `409`. The actor is always taken from the token, never from the body.

## Incidents

Roles: reads for `ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`, `VIEWER`; writes for `ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`.

- `GET /api/incidents?status=&limit=100` — list incidents, newest first.
- `GET /api/incidents/summary` — counts by status.
- `GET /api/incidents/{id}` — full incident: `title`, `description`, `severity`, `status`, `assignedTo`, `relatedAlerts`, `timeline`, `notes`.
- `POST /api/incidents` — create manually. Body: `{ title, description?, severity }`.
- `PATCH /api/incidents/{id}` — update. Body: `{ title?, description?, severity?, status?, assignedTo? }`; records a timeline entry per changed field.
- `POST /api/incidents/{id}/notes` — body `{ text }`; appends an analyst note and returns it.
- `POST /api/incidents/{id}/alerts` — body `{ alertId, ruleId?, ruleName?, eventType?, severity?, sourceIp?, description? }`; links an open alert and records a timeline entry (deduped by `alertId`).

Incidents are also created automatically: the incident-service consumes `siem.alerts` and groups unresolved alerts by matching `sourceIp`.

## Search

Roles: `ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`, `VIEWER`. Backed by OpenSearch (`siem-events`, `siem-alerts`); the service indexes both Kafka streams as they are produced.

- `GET /api/search/summary` — `{ eventsCount, alertsCount, eventsBySeverity, alertsBySeverity }` where the two maps are severity → count.
- `GET /api/search/events?q=&limit=50` — indexed event hits, newest first. `q` (≤ 256 characters) uses simple query syntax: terms are ANDed; `|` is OR, `-` is NOT, `"…"` is a phrase and `*` is a prefix (`ransom*`). `limit` is clamped to 1–100; an empty `q` returns the most recent events. Returns `503` if OpenSearch is unavailable.
- `GET /api/search/alerts?q=&limit=50` — same contract for generated alerts.
- Each hit is `{ index, id, timestamp, fields }` where `fields` is the indexed document (e.g. `eventType`, `severity`, `sourceIp`, `ruleId`, `status`).

## Threat Intelligence

Roles: reads for all four roles; writes for `ADMIN`, `SOC_MANAGER`. No external feeds are connected; indicators are entered by analysts (`source: ANALYST`) or loaded by the optional demo seed (`source: SIMULATED_DEMO`).

- `GET /api/threat-intel/indicators?activeOnly=true&limit=` — indicators.
- `GET /api/threat-intel/indicators/{id}`
- `POST /api/threat-intel/indicators` — body `{ type: IP|DOMAIN|MD5|SHA1|SHA256, value, severity? (default MEDIUM), description?, expiresAt? }`. Values are validated and canonicalised (lower-case hashes/domains, normalised IPs); duplicates return `409`.
- `DELETE /api/threat-intel/indicators/{id}` — deactivates (history is kept); `204`.
- `GET /api/threat-intel/sightings?indicatorId=&limit=` — events whose `sourceIp`, `destinationIp`, or attributes `fileHash`, `sha256`, `sha1`, `md5`, `domain`, `dnsQuery`, `host` equal an active indicator.
- `GET /api/threat-intel/lookup?value=` — active indicators matching a value.
- `GET /api/threat-intel/geo?ip=…` — locations of 1–200 IPs (repeat `ip`) from the optional MaxMind GeoLite2 City database: `{ database: { available, edition, buildDate, attribution }, results: [{ ip, status, countryCode, country, city, latitude, longitude, accuracyRadiusKm }] }`. `status`: `LOCATED`, `NOT_FOUND`, `INTERNAL` (private, loopback, link-local, CGNAT, ULA: never looked up), `UNAVAILABLE` (no database installed) or `INVALID` (not a literal IP; hostnames are never resolved).

## Audit

Roles: `ADMIN`, `SOC_MANAGER`.

- `GET /api/audit/events?actor=&resourceType=RULE|ALERT|INCIDENT&resourceId=&from=&limit=100` — append-only audit trail (`limit` ≤ 500), newest first: rule changes, alert workflow history and incident timeline entries with the acting user.
- `GET /api/audit/verify` — recomputes every hash chain (ADR-009). Always `200`; `valid` says whether the log is intact. Per chain: `entries`, `headSeq`, `headHash` (record it elsewhere to anchor the chain), and for a broken chain `firstBrokenSeq`, `firstBrokenEntryId`, `problem`. Also `legacyEntries` (written before chaining; not verifiable) and `unchainedEntries`/`unchainedEntryIds` (added outside the chain; always tampering). Reads the whole log: call it on demand, not on every page load.

## Authorization Rules

- Event, alert, and incident writes require `ADMIN`, `SOC_MANAGER`, or `SECURITY_ANALYST`.
- Event, alert, incident, rule, detection, and search reads also allow `VIEWER`. Every `VIEWER` write is refused with `403` by both the gateway and the owning service.
- Rule enable/disable/severity changes require `ADMIN` or `SOC_MANAGER`.
- Threat-intel writes and all audit access require `ADMIN` or `SOC_MANAGER`.
- The matrix is tested cell-by-cell in `AuthorizationMatrixTest` (gateway).