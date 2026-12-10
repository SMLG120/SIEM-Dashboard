-- ADR-008: alert-service and incident-service now publish through a transactional outbox. A relay
-- retry can re-send a message at a new Kafka offset, which uq_audit_source cannot recognise, so the
-- stable outbox message ID (siem-message-id header) is stored and de-duplicated too. Older records
-- and producers without an outbox (siem.rules) leave it NULL.
ALTER TABLE siem_audit_log ADD COLUMN IF NOT EXISTS source_message_id UUID;
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_message_id ON siem_audit_log (source_message_id)
    WHERE source_message_id IS NOT NULL;
