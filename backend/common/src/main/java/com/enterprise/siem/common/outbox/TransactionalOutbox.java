package com.enterprise.siem.common.outbox;

import com.enterprise.siem.common.correlation.CorrelationId;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import tools.jackson.databind.ObjectMapper;

import java.sql.Timestamp;
import java.time.Clock;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Writes a Kafka message into the service's outbox table <em>in the caller's database transaction</em>
 * (ADR-008).
 *
 * <p>This solves the dual-write problem: "update PostgreSQL, then send to Kafka" is two operations, and
 * a crash or broker outage between them silently loses the message. Here the message row commits or
 * rolls back together with the change it describes; {@link ServiceOutboxRelay} publishes it afterwards
 * and retries until Kafka acknowledges. Each row gets a stable message ID, sent as the
 * {@value #MESSAGE_ID_HEADER} header, so a consumer can drop the duplicate a retry may produce.
 */
public class TransactionalOutbox {
    public static final String MESSAGE_ID_HEADER = "siem-message-id";
    private static final Pattern TABLE = Pattern.compile("[a-z_][a-z0-9_]{0,62}");

    private final JdbcClient jdbc;
    private final ObjectMapper json;
    private final String table;
    private final Clock clock;

    public TransactionalOutbox(JdbcClient jdbc, ObjectMapper json, String table) {
        this(jdbc, json, table, Clock.systemUTC());
    }

    TransactionalOutbox(JdbcClient jdbc, ObjectMapper json, String table, Clock clock) {
        this.jdbc = jdbc;
        this.json = json;
        this.table = validTable(table);
        this.clock = clock;
    }

    /**
     * Queues {@code payload} (serialised as JSON) for {@code topic}. Must be called inside the
     * transaction that makes the change: otherwise the message could exist without the change, or the
     * reverse, which is exactly what the outbox is for.
     *
     * @return the message ID consumers use to de-duplicate
     */
    public UUID append(String topic, String key, Object payload) {
        if (!TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new IllegalStateException("Outbox writes must join the transaction of the change they describe");
        }
        UUID messageId = UUID.randomUUID();
        jdbc.sql("INSERT INTO " + table + " (message_id, topic, message_key, payload, created_at, correlation_id)"
                        + " VALUES (:messageId, :topic, :key, :payload, :createdAt, :correlationId)")
                .param("messageId", messageId)
                .param("topic", topic)
                .param("key", key)
                .param("payload", json.writeValueAsString(payload))
                .param("createdAt", Timestamp.from(clock.instant()))
                .param("correlationId", CorrelationId.current().orElse(null))
                .update();
        return messageId;
    }

    String table() {
        return table;
    }

    /** The name is concatenated into SQL, so only a plain identifier from configuration is accepted. */
    static String validTable(String table) {
        if (table == null || !TABLE.matcher(table).matches()) {
            throw new IllegalArgumentException("siem.outbox.table must be a lower-case SQL identifier, got: " + table);
        }
        return table;
    }
}
