-- Forensic timeline (V3 Phase 5): alerts for one IP or user within a time window, newest first.
-- The composite index also serves every query the single-column source_ip index did.
CREATE INDEX IF NOT EXISTS idx_alert_source_ip_created ON siem_alert (source_ip, created_at DESC);
DROP INDEX IF EXISTS idx_alert_source_ip;
CREATE INDEX IF NOT EXISTS idx_alert_user_created ON siem_alert (user_name, created_at DESC);
