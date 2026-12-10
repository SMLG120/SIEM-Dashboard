-- Transactional outbox (ADR-008): messages for incident timeline entries (siem.incidents) are written here in the same
-- transaction as the change, then published to Kafka by the relay in the common module.
CREATE TABLE IF NOT EXISTS siem_incident_outbox (
    id           BIGSERIAL PRIMARY KEY,
    message_id   UUID        NOT NULL UNIQUE, -- sent as the siem-message-id header; consumers dedupe on it
    topic        TEXT        NOT NULL,
    message_key  TEXT,
    payload      TEXT        NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ,
    attempts     INTEGER     NOT NULL DEFAULT 0,
    last_error   TEXT
);

CREATE INDEX IF NOT EXISTS idx_siem_incident_outbox_pending ON siem_incident_outbox (id) WHERE published_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_siem_incident_outbox_published ON siem_incident_outbox (published_at) WHERE published_at IS NOT NULL;
