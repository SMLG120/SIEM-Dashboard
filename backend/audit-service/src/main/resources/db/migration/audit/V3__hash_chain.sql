-- ADR-009: hash-chained audit log (audit finding F3).
--
-- Each new entry stores entry_hash = SHA-256(canonical(entry, prev_hash)), where prev_hash is the hash
-- of the previous entry in the same chain. Editing, deleting or inserting a row breaks a link, and
-- GET /api/audit/verify finds it. There is one chain per source topic-partition: every Kafka partition
-- is consumed by one consumer at a time, so a chain grows in a single order without a global lock.
--
-- Limit: this makes tampering *evident*, not impossible. Someone with write access to the database can
-- recompute the whole chain and its head. Closing that needs the head hashes anchored outside the
-- database (e.g. write-once object storage), which is a later step.
ALTER TABLE siem_audit_log ADD COLUMN IF NOT EXISTS chain_id VARCHAR(80);
ALTER TABLE siem_audit_log ADD COLUMN IF NOT EXISTS chain_seq BIGINT;
ALTER TABLE siem_audit_log ADD COLUMN IF NOT EXISTS prev_hash CHAR(64);
ALTER TABLE siem_audit_log ADD COLUMN IF NOT EXISTS entry_hash CHAR(64);
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_chain_seq ON siem_audit_log (chain_id, chain_seq)
    WHERE chain_id IS NOT NULL;

-- Latest link of each chain. Locked FOR UPDATE on every append, so even two replicas briefly sharing a
-- partition during a rebalance cannot fork a chain. Also lets verification notice deleted tail entries.
CREATE TABLE IF NOT EXISTS siem_audit_chain_head (
    chain_id   VARCHAR(80) PRIMARY KEY,
    last_seq   BIGINT      NOT NULL,
    last_hash  CHAR(64)    NOT NULL,
    updated_at TIMESTAMP   NOT NULL
);

-- Rows that existed before this migration cannot be chained: the append-only trigger forbids the UPDATE
-- a backfill would need. They are reported as "legacy"; any unchained row with a higher id is tampering.
CREATE TABLE IF NOT EXISTS siem_audit_chain_start (
    singleton       BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    chained_from_id BIGINT    NOT NULL,
    started_at      TIMESTAMP NOT NULL
);
INSERT INTO siem_audit_chain_start (chained_from_id, started_at)
SELECT COALESCE(MAX(id), 0), now() FROM siem_audit_log
ON CONFLICT DO NOTHING;
