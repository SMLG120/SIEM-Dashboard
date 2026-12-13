-- Synthetic volume for load tests (V3 Phase 3). NEVER run against a real deployment: it inserts
-- hundreds of thousands of fake alerts, events and incidents. Every row is marked (ids start with
-- 'seed-', events have category 'LOAD_SEED') so it can be told apart from real data.
--
-- Guard: refuses to run unless the session sets siem.load_seed = 'yes' (scripts/load-test.sh seed does).
-- Volumes (override with psql -v): alerts=200000 over 90 days, events=1000000 over 30 days, incidents=5000.
\set ON_ERROR_STOP on
\if :{?alerts} \else \set alerts 200000 \endif
\if :{?events} \else \set events 1000000 \endif
\if :{?incidents} \else \set incidents 5000 \endif

DO $$
BEGIN
  IF current_setting('siem.load_seed', true) IS DISTINCT FROM 'yes' THEN
    RAISE EXCEPTION 'refusing to seed: SET siem.load_seed = ''yes'' first (test stacks only)';
  END IF;
END $$;

-- Alerts: 20 rules with a skewed frequency, mostly resolved (as in a working SOC), 90 days.
INSERT INTO siem_alert (id, created_at, rule_id, rule_name, description, severity, event_type, event_id,
                        source_ip, user_name, status, assigned_to, rule_version, mitre, evidence, updated_at)
SELECT 'seed-a-' || g,
       now() - (random() * interval '90 days'),
       'SIEM-' || (1001 + floor(power(random(), 2) * 20))::int,
       'Seeded rule ' || (1001 + floor(power(random(), 2) * 20))::int,
       'Synthetic alert for load testing',
       (ARRAY['LOW','MEDIUM','MEDIUM','HIGH','HIGH','CRITICAL'])[1 + floor(random() * 6)::int],
       (ARRAY['LOGIN_FAILURE','PORT_SCAN','MALWARE_DETECTED','PRIVILEGE_ESCALATION'])[1 + floor(random() * 4)::int],
       'seed-e-' || g,
       '10.' || floor(random() * 256)::int || '.' || floor(random() * 256)::int || '.' || floor(random() * 256)::int,
       'user' || floor(random() * 500)::int,
       CASE WHEN r < 0.85 THEN 'RESOLVED' WHEN r < 0.93 THEN 'OPEN' WHEN r < 0.97 THEN 'ACKNOWLEDGED' ELSE 'INVESTIGATING' END,
       CASE WHEN r < 0.93 AND r >= 0.85 THEN NULL ELSE 'analyst' || floor(random() * 8)::int END,
       1, '[]', '{"ruleType":"SINGLE","matchedConditions":[],"eventIds":[]}', now()
FROM (SELECT g, random() AS r FROM generate_series(1, :alerts) AS g) s;
-- Timestamps above use the session zone; the services store UTC wall-clock. Close enough for volume.

-- Events: 30 days.
INSERT INTO siem_event (id, timestamp, event_type, severity, category, source_ip, source_host, user_name, message,
                        received_at, schema_version, attributes)
SELECT 'seed-e-' || g, t, (ARRAY['LOGIN_FAILURE','LOGIN_SUCCESS','PORT_SCAN','DNS_QUERY','FILE_ACCESS'])[1 + floor(random() * 5)::int],
       (ARRAY['INFO','LOW','MEDIUM','HIGH','CRITICAL'])[1 + floor(random() * 5)::int], 'LOAD_SEED',
       '10.' || floor(random() * 256)::int || '.' || floor(random() * 256)::int || '.' || floor(random() * 256)::int,
       'host' || floor(random() * 200)::int, 'user' || floor(random() * 500)::int, 'Synthetic event', t, 2, '{}'
FROM (SELECT g, now() - (random() * interval '30 days') AS t FROM generate_series(1, :events) AS g) s;

-- Incidents, each linked to one seeded alert; payload in the shape the incident service writes.
INSERT INTO siem_incident (id, title, description, severity, status, assigned_to, created_at, updated_at, payload)
SELECT 'seed-i-' || g, 'Seeded incident ' || g, 'Synthetic incident for load testing',
       (ARRAY['LOW','MEDIUM','HIGH','CRITICAL'])[1 + floor(random() * 4)::int],
       (ARRAY['OPEN','INVESTIGATING','CONTAINED','RESOLVED','CLOSED','CLOSED','CLOSED'])[1 + floor(random() * 7)::int],
       'analyst' || floor(random() * 8)::int, t, t,
       '{"relatedAlerts":[],"timeline":[{"occurredAt":"' || to_char(t AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
         || '","actor":"system","action":"INCIDENT_CREATED","detail":"seeded"}],"notes":[]}'
FROM (SELECT g, now() - (random() * interval '90 days') AS t FROM generate_series(1, :incidents) AS g) s;

INSERT INTO siem_incident_alert (incident_id, alert_id, source_ip, linked_at)
SELECT 'seed-i-' || g, 'seed-a-' || g, NULL, now() FROM generate_series(1, :incidents) AS g;

ANALYZE siem_alert; ANALYZE siem_event; ANALYZE siem_incident; ANALYZE siem_incident_alert;
SELECT (SELECT count(*) FROM siem_alert) AS alerts, (SELECT count(*) FROM siem_event) AS events,
       (SELECT count(*) FROM siem_incident) AS incidents;
