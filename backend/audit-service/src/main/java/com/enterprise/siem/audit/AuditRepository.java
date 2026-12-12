package com.enterprise.siem.audit;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Repository
public class AuditRepository {
    private final JdbcClient jdbc;

    public AuditRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * Appends one entry to its hash chain (ADR-009), in one transaction:
     * <ol>
     *   <li>lock the chain head ({@code FOR UPDATE}), so appends to one chain are strictly ordered;</li>
     *   <li>skip duplicates: the same Kafka coordinates (redelivery) or the same outbox message ID
     *   (a relay retry at a new offset);</li>
     *   <li>insert the entry linked to the previous hash, then advance the head.</li>
     * </ol>
     * Any other conflict, such as a chain sequence already taken, is an error rather than a silent skip:
     * the record is retried and then dead-lettered, never dropped.
     *
     * @param messageId the outbox message ID, or null when the producer has none
     * @return false when this record was already stored
     */
    @Transactional
    public boolean append(Instant occurredAt, String actor, String action, String resourceType, String resourceId,
                          String detail, String topic, int partition, long offset, UUID messageId) {
        String chainId = AuditChain.chainId(topic, partition);
        LocalDateTime now = AuditChain.stored(Instant.now());
        jdbc.sql("INSERT INTO siem_audit_chain_head (chain_id, last_seq, last_hash, updated_at)"
                        + " VALUES (:chain, 0, :genesis, :now) ON CONFLICT DO NOTHING")
                .param("chain", chainId).param("genesis", AuditChain.GENESIS).param("now", now)
                .update();
        Head head = jdbc.sql("SELECT last_seq, last_hash FROM siem_audit_chain_head WHERE chain_id = :chain FOR UPDATE")
                .param("chain", chainId)
                .query((rs, n) -> new Head(rs.getLong("last_seq"), rs.getString("last_hash")))
                .single();

        boolean duplicate = jdbc.sql("""
                        SELECT EXISTS (SELECT 1 FROM siem_audit_log
                                       WHERE (source_topic = :topic AND source_partition = :partition AND source_offset = :offset)
                                          OR (CAST(:messageId AS UUID) IS NOT NULL AND source_message_id = :messageId))
                        """)
                .param("topic", topic).param("partition", partition).param("offset", offset)
                .param("messageId", messageId)
                .query(Boolean.class).single();
        if (duplicate) {
            return false;
        }

        AuditChain.Entry entry = new AuditChain.Entry(chainId, head.seq() + 1, head.hash(), AuditChain.stored(occurredAt),
                now, truncate(actor, 128), truncate(action, 64), resourceType, truncate(resourceId, 128),
                truncate(detail, 1000), topic, partition, offset, messageId);
        String hash = AuditChain.hash(entry);
        jdbc.sql("""
                        INSERT INTO siem_audit_log (occurred_at, recorded_at, actor, action, resource_type, resource_id,
                                                    detail, source_topic, source_partition, source_offset,
                                                    source_message_id, chain_id, chain_seq, prev_hash, entry_hash)
                        VALUES (:occurredAt, :recordedAt, :actor, :action, :resourceType, :resourceId, :detail,
                                :topic, :partition, :offset, :messageId, :chain, :seq, :prevHash, :hash)
                        """)
                .param("occurredAt", entry.occurredAt())
                .param("recordedAt", entry.recordedAt())
                .param("actor", entry.actor())
                .param("action", entry.action())
                .param("resourceType", entry.resourceType())
                .param("resourceId", entry.resourceId())
                .param("detail", entry.detail())
                .param("topic", topic).param("partition", partition).param("offset", offset)
                .param("messageId", messageId)
                .param("chain", chainId).param("seq", entry.seq()).param("prevHash", entry.prevHash()).param("hash", hash)
                .update();
        jdbc.sql("UPDATE siem_audit_chain_head SET last_seq = :seq, last_hash = :hash, updated_at = :now WHERE chain_id = :chain")
                .param("seq", entry.seq()).param("hash", hash).param("now", now).param("chain", chainId)
                .update();
        return true;
    }

    private record Head(long seq, String hash) {
    }

    public List<AuditEntry> search(String actor, String resourceType, String resourceId, Instant from, int limit) {
        List<String> where = new ArrayList<>();
        Map<String, Object> params = new LinkedHashMap<>();
        if (actor != null) {
            where.add("actor = :actor");
            params.put("actor", actor);
        }
        if (resourceType != null) {
            where.add("resource_type = :resourceType");
            params.put("resourceType", resourceType);
        }
        if (resourceId != null) {
            where.add("resource_id = :resourceId");
            params.put("resourceId", resourceId);
        }
        if (from != null) {
            where.add("occurred_at >= :from");
            params.put("from", Timestamp.from(from));
        }
        params.put("limit", limit);
        return jdbc.sql("SELECT id, occurred_at, actor, action, resource_type, resource_id, detail FROM siem_audit_log"
                        + (where.isEmpty() ? "" : " WHERE " + String.join(" AND ", where))
                        + " ORDER BY occurred_at DESC, id DESC LIMIT :limit")
                .params(params)
                .query((rs, n) -> new AuditEntry(rs.getLong("id"), rs.getTimestamp("occurred_at").toInstant(),
                        rs.getString("actor"), rs.getString("action"), rs.getString("resource_type"),
                        rs.getString("resource_id"), rs.getString("detail")))
                .list();
    }

    private static String truncate(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }
}
