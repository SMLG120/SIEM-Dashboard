package com.enterprise.siem.audit;

import com.enterprise.siem.audit.AuditChainVerifier.ChainReport;
import com.enterprise.siem.audit.AuditChainVerifier.VerificationReport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.jdbc.test.autoconfigure.JdbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * ADR-009: the audit log is hash-chained, so changing, deleting or slipping in a row is detected.
 * Each test simulates an attacker with database access by disabling the append-only trigger, which
 * the table owner can do (audit F3). Every test runs in a transaction that is rolled back.
 */
@JdbcTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({AuditRepository.class, AuditChainVerifier.class})
class AuditChainTest {
    private static final String CHAIN = "siem.audit-0";

    @Autowired
    private AuditRepository repository;

    @Autowired
    private AuditChainVerifier verifier;

    @Autowired
    private JdbcClient jdbc;

    private long baseOffset;

    @BeforeEach
    void offsets() {
        baseOffset = Math.abs(UUID.randomUUID().getMostSignificantBits() % 1_000_000_000L);
    }

    private void append(int count) {
        for (int i = 0; i < count; i++) {
            repository.append(Instant.parse("2026-12-11T10:00:00.123456789Z").plusSeconds(i), "sam.analyst",
                    "ALERT_ACKNOWLEDGED", "ALERT", "A-" + i, "OPEN -> ACKNOWLEDGED", "siem.audit", 0, baseOffset + i, null);
        }
    }

    private long idAtSeq(long seq) {
        return jdbc.sql("SELECT id FROM siem_audit_log WHERE chain_id = :c AND chain_seq = :s")
                .param("c", CHAIN).param("s", seq).query(Long.class).single();
    }

    private void asAttacker(String sql, Object... params) {
        jdbc.sql("ALTER TABLE siem_audit_log DISABLE TRIGGER siem_audit_log_append_only").update();
        var statement = jdbc.sql(sql);
        for (int i = 0; i < params.length; i++) {
            statement = statement.param(i + 1, params[i]);
        }
        statement.update();
        jdbc.sql("ALTER TABLE siem_audit_log ENABLE TRIGGER siem_audit_log_append_only").update();
    }

    private ChainReport chain(VerificationReport report) {
        return report.chains().stream().filter(c -> c.chainId().equals(CHAIN)).findFirst().orElseThrow();
    }

    @Test
    void untouchedLogVerifies() {
        append(5);
        VerificationReport report = verifier.verify();
        assertThat(report.valid()).isTrue();
        assertThat(chain(report).entries()).isEqualTo(5);
        assertThat(chain(report).headSeq()).isEqualTo(5);
        assertThat(chain(report).headHash()).hasSize(64);
    }

    @Test
    void editedEntryIsDetectedAtThatEntry() {
        append(5);
        long tampered = idAtSeq(3);
        asAttacker("UPDATE siem_audit_log SET actor = 'someone.else' WHERE id = ?", tampered);

        ChainReport chain = chain(verifier.verify());
        assertThat(chain.valid()).isFalse();
        assertThat(chain.firstBrokenSeq()).isEqualTo(3);
        assertThat(chain.firstBrokenEntryId()).isEqualTo(tampered);
    }

    @Test
    void deletedEntryIsDetected() {
        append(5);
        asAttacker("DELETE FROM siem_audit_log WHERE id = ?", idAtSeq(2));

        ChainReport chain = chain(verifier.verify());
        assertThat(chain.valid()).isFalse();
        assertThat(chain.firstBrokenSeq()).isEqualTo(2);
    }

    @Test
    void deletedLatestEntriesAreDetectedAgainstTheHead() {
        append(5);
        asAttacker("DELETE FROM siem_audit_log WHERE chain_id = ? AND chain_seq >= 4", CHAIN);

        ChainReport chain = chain(verifier.verify());
        assertThat(chain.valid()).isFalse();
        assertThat(chain.problem()).contains("missing");
    }

    @Test
    void rowSlippedInWithoutAChainIsDetected() {
        append(2);
        asAttacker("""
                INSERT INTO siem_audit_log (occurred_at, recorded_at, actor, action, resource_type, resource_id,
                                            source_topic, source_partition, source_offset)
                VALUES (now(), now(), 'ghost', 'ALERT_CLOSED', 'ALERT', 'A-9', 'siem.audit', 0, ?)""", baseOffset + 99);

        VerificationReport report = verifier.verify();
        assertThat(report.valid()).isFalse();
        assertThat(report.unchainedEntryIds()).hasSize(1);
    }

    @Test
    void redeliveryDoesNotExtendTheChain() {
        append(3);
        boolean stored = repository.append(Instant.now(), "sam.analyst", "ALERT_ACKNOWLEDGED", "ALERT", "A-0",
                "OPEN -> ACKNOWLEDGED", "siem.audit", 0, baseOffset, null);

        assertThat(stored).isFalse();
        VerificationReport report = verifier.verify();
        assertThat(report.valid()).isTrue();
        assertThat(chain(report).headSeq()).isEqualTo(3);
    }
}
