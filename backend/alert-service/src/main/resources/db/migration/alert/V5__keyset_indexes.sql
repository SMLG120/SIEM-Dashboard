-- F9 keyset pagination. Pages are read with WHERE (sort key) < (cursor) ORDER BY sort key DESC LIMIT n;
-- these indexes hold exactly that key, so every page is an index range scan however deep it is.
-- The id column is the tiebreaker that makes the order total when alerts share a timestamp.
CREATE INDEX IF NOT EXISTS idx_alert_created_id ON siem_alert (created_at DESC, id DESC);
DROP INDEX IF EXISTS idx_alert_created_at; -- a prefix of the index above

-- Severity sort. The expression must match AlertRepository.SEVERITY_RANK for the planner to use it.
CREATE INDEX IF NOT EXISTS idx_alert_severity_rank ON siem_alert (
    (CASE severity WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END) DESC,
    created_at DESC, id DESC);
