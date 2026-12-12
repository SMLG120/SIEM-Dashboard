package com.enterprise.siem.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.UUID;

/**
 * Hashing rules for the audit chain (ADR-009). Kept in one place so that writing and verifying can
 * never disagree.
 *
 * <p>{@code entry_hash = SHA-256(canonical(entry))}, where the canonical form includes the previous
 * entry's hash. Each field is written as {@code <length>:<value>} (or {@code ~} for null), so two
 * different entries can never produce the same bytes; plain concatenation could ({@code "ab"+"c"} vs
 * {@code "a"+"bc"}).
 */
final class AuditChain {
    static final String GENESIS = "0".repeat(64);
    private static final String VERSION = "siem-audit-chain-v1";
    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSSSSS");

    private AuditChain() {
    }

    /** One chain per source topic-partition: each is consumed by one consumer at a time. */
    static String chainId(String topic, int partition) {
        return topic + "-" + partition;
    }

    /**
     * The value exactly as the {@code TIMESTAMP} column stores it: local wall-clock time at microsecond
     * precision. Hashing the stored value (not an {@link Instant}) keeps verification independent of the
     * verifier's time zone.
     */
    static LocalDateTime stored(Instant instant) {
        return LocalDateTime.ofInstant(instant, ZoneId.systemDefault()).truncatedTo(ChronoUnit.MICROS);
    }

    record Entry(String chainId, long seq, String prevHash, LocalDateTime occurredAt, LocalDateTime recordedAt,
                 String actor, String action, String resourceType, String resourceId, String detail,
                 String sourceTopic, int sourcePartition, long sourceOffset, UUID sourceMessageId) {
    }

    static String hash(Entry e) {
        StringBuilder canonical = new StringBuilder(256);
        field(canonical, VERSION);
        field(canonical, e.chainId());
        field(canonical, Long.toString(e.seq()));
        field(canonical, e.prevHash());
        field(canonical, e.occurredAt() == null ? null : TIMESTAMP.format(e.occurredAt()));
        field(canonical, e.recordedAt() == null ? null : TIMESTAMP.format(e.recordedAt()));
        field(canonical, e.actor());
        field(canonical, e.action());
        field(canonical, e.resourceType());
        field(canonical, e.resourceId());
        field(canonical, e.detail());
        field(canonical, e.sourceTopic());
        field(canonical, Integer.toString(e.sourcePartition()));
        field(canonical, Long.toString(e.sourceOffset()));
        field(canonical, e.sourceMessageId() == null ? null : e.sourceMessageId().toString());
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(canonical.toString().getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e1) {
            throw new IllegalStateException("SHA-256 is required by every Java runtime", e1);
        }
    }

    private static void field(StringBuilder out, String value) {
        if (value == null) {
            out.append('~');
        } else {
            out.append(value.length()).append(':').append(value);
        }
    }
}
