-- F4: the request's correlation ID, stored with the message because the relay publishes it later
-- from another thread. NULL for rows written before this migration or outside a request.
ALTER TABLE siem_event_outbox ADD COLUMN IF NOT EXISTS correlation_id VARCHAR(64);
