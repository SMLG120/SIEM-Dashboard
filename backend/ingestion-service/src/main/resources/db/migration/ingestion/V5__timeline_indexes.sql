-- Forensic timeline (V3 Phase 5): events for one user, host or destination IP within a time window.
-- source_ip already has (source_ip, timestamp DESC) from V2.
CREATE INDEX IF NOT EXISTS idx_siem_event_user_ts ON siem_event (user_name, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_siem_event_host_ts ON siem_event (source_host, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_siem_event_dest_ip_ts ON siem_event (destination_ip, "timestamp" DESC);
