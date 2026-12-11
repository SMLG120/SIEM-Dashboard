package com.enterprise.siem.audit;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Recomputes every audit hash chain and reports the first broken link of each (ADR-009).
 *
 * <p>The whole check reads one consistent snapshot (REPEATABLE READ), so entries appended while it
 * runs neither appear half-way nor cause false alarms. Each chain is read in pages by sequence
 * number, so memory stays flat however long the log grows.
 */
@Component
public class AuditChainVerifier {
    static final String LIMITS = "Tamper-evident, not tamper-proof: an edited, deleted or inserted entry is "
            + "detected, but someone with write access to the database can recompute a whole chain and its head. "
            + "Record the head hashes outside the database (e.g. write-once storage) to detect that too.";
    private static final int PAGE = 2_000;
    private static final int MAX_LISTED = 20;

    private final JdbcClient jdbc;

    public AuditChainVerifier(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * @param chainId   topic-partition, e.g. {@code siem.audit-0}
     * @param entries   chained entries walked
     * @param headSeq   sequence number the head records (the latest entry)
     * @param headHash  hash of the latest entry; save it elsewhere to anchor the chain
     * @param valid     every link and the head check out
     * @param firstBrokenSeq     sequence number of the first entry that fails, if any
     * @param firstBrokenEntryId row id of that entry, if it exists
     * @param problem   what is wrong, in words
     */
    public record ChainReport(String chainId, long entries, long headSeq, String headHash, boolean valid,
                              Long firstBrokenSeq, Long firstBrokenEntryId, String problem) {
    }

    /**
     * @param legacyEntries      entries written before chaining started; they cannot be verified
     * @param unchainedEntryIds  entries without a chain written after chaining started: always tampering
     */
    public record VerificationReport(boolean valid, Instant verifiedAt, long chainedEntries, long legacyEntries,
                                     long unchainedEntries, List<Long> unchainedEntryIds, List<ChainReport> chains,
                                     String limits) {
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public VerificationReport verify() {
        long chainedFrom = jdbc.sql("SELECT chained_from_id FROM siem_audit_chain_start")
                .query(Long.class).optional().orElse(0L);
        Map<String, Head> heads = new LinkedHashMap<>();
        jdbc.sql("SELECT chain_id, last_seq, last_hash FROM siem_audit_chain_head ORDER BY chain_id")
                .query((rs, n) -> heads.put(rs.getString("chain_id"), new Head(rs.getLong("last_seq"), rs.getString("last_hash"))))
                .list();
        TreeSet<String> chainIds = new TreeSet<>(heads.keySet());
        chainIds.addAll(jdbc.sql("SELECT DISTINCT chain_id FROM siem_audit_log WHERE chain_id IS NOT NULL")
                .query(String.class).list());

        List<ChainReport> chains = new ArrayList<>();
        long chained = 0;
        for (String chainId : chainIds) {
            ChainReport report = verifyChain(chainId, heads.get(chainId));
            chained += report.entries();
            chains.add(report);
        }

        long legacy = jdbc.sql("SELECT COUNT(*) FROM siem_audit_log WHERE chain_id IS NULL AND id <= :from")
                .param("from", chainedFrom).query(Long.class).single();
        long unchained = jdbc.sql("SELECT COUNT(*) FROM siem_audit_log WHERE chain_id IS NULL AND id > :from")
                .param("from", chainedFrom).query(Long.class).single();
        List<Long> unchainedIds = jdbc.sql("SELECT id FROM siem_audit_log WHERE chain_id IS NULL AND id > :from ORDER BY id LIMIT :limit")
                .param("from", chainedFrom).param("limit", MAX_LISTED).query(Long.class).list();

        boolean valid = unchained == 0 && chains.stream().allMatch(ChainReport::valid);
        return new VerificationReport(valid, Instant.now(), chained, legacy, unchained, unchainedIds, chains, LIMITS);
    }

    private ChainReport verifyChain(String chainId, Head head) {
        long expectedSeq = 1;
        String expectedPrev = AuditChain.GENESIS;
        long walked = 0;
        long headSeq = head == null ? 0 : head.seq();
        String headHash = head == null ? null : head.hash();
        while (true) {
            List<Row> page = jdbc.sql("""
                            SELECT id, chain_seq, prev_hash, entry_hash, occurred_at, recorded_at, actor, action,
                                   resource_type, resource_id, detail, source_topic, source_partition, source_offset,
                                   source_message_id
                            FROM siem_audit_log
                            WHERE chain_id = :chain AND chain_seq >= :from
                            ORDER BY chain_seq LIMIT :limit
                            """)
                    .param("chain", chainId).param("from", expectedSeq).param("limit", PAGE)
                    .query((rs, n) -> new Row(rs.getLong("id"), rs.getLong("chain_seq"), rs.getString("prev_hash"),
                            rs.getString("entry_hash"), new AuditChain.Entry(chainId, rs.getLong("chain_seq"),
                            rs.getString("prev_hash"), rs.getObject("occurred_at", LocalDateTime.class),
                            rs.getObject("recorded_at", LocalDateTime.class), rs.getString("actor"), rs.getString("action"),
                            rs.getString("resource_type"), rs.getString("resource_id"), rs.getString("detail"),
                            rs.getString("source_topic"), rs.getInt("source_partition"), rs.getLong("source_offset"),
                            rs.getObject("source_message_id", UUID.class))))
                    .list();
            for (Row row : page) {
                if (row.seq() != expectedSeq) {
                    return broken(chainId, walked, headSeq, headHash, expectedSeq, null,
                            "entry " + expectedSeq + " is missing (deleted?)");
                }
                if (!expectedPrev.equals(row.prevHash())) {
                    return broken(chainId, walked, headSeq, headHash, row.seq(), row.id(),
                            "link to the previous entry is broken");
                }
                if (!AuditChain.hash(row.entry()).equals(row.hash())) {
                    return broken(chainId, walked, headSeq, headHash, row.seq(), row.id(),
                            "entry content does not match its hash (edited?)");
                }
                walked++;
                expectedSeq++;
                expectedPrev = row.hash();
            }
            if (page.size() < PAGE) {
                break;
            }
        }
        long lastSeq = expectedSeq - 1;
        if (head == null) {
            return broken(chainId, walked, 0, null, null, null, "chain has entries but no head record");
        }
        if (head.seq() > lastSeq) {
            return broken(chainId, walked, headSeq, headHash, lastSeq + 1, null,
                    "entries " + (lastSeq + 1) + ".." + head.seq() + " are missing (deleted?)");
        }
        if (head.seq() < lastSeq || !head.hash().equals(expectedPrev)) {
            return broken(chainId, walked, headSeq, headHash, head.seq() + 1, null,
                    "head does not match the last entry");
        }
        return new ChainReport(chainId, walked, headSeq, headHash, true, null, null, null);
    }

    private static ChainReport broken(String chainId, long walked, long headSeq, String headHash, Long seq, Long id,
                                      String problem) {
        return new ChainReport(chainId, walked, headSeq, headHash, false, seq, id, problem);
    }

    private record Head(long seq, String hash) {
    }

    private record Row(long id, long seq, String prevHash, String hash, AuditChain.Entry entry) {
    }
}
