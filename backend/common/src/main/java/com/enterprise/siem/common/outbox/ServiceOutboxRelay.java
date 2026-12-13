package com.enterprise.siem.common.outbox;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import com.enterprise.siem.common.correlation.CorrelationId;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.header.internals.RecordHeader;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.context.SmartLifecycle;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.SendResult;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Publishes a service's outbox rows to Kafka (ADR-008).
 *
 * <ul>
 *   <li>Rows are claimed with {@code FOR UPDATE SKIP LOCKED}, so several replicas can relay at once
 *   without publishing the same row concurrently.</li>
 *   <li>A batch is sent in one go (the producer batches it), then acknowledgements are checked in
 *   order. Rows up to the first failure are marked published; the failed row and everything after it
 *   stay pending and are retried on the next tick, so nothing is skipped.</li>
 *   <li>Rows after a failure may already have reached Kafka; resending them is harmless because each
 *   carries a stable {@value TransactionalOutbox#MESSAGE_ID_HEADER} header that consumers de-duplicate on.</li>
 * </ul>
 */
public class ServiceOutboxRelay implements SmartLifecycle {
    private static final Logger log = LoggerFactory.getLogger(ServiceOutboxRelay.class);

    private final JdbcClient jdbc;
    private final TransactionTemplate transactions;
    private final KafkaTemplate<String, String> kafka;
    private final String table;
    private final int batchSize;
    private final Duration pollInterval;
    private final Duration sendTimeout;
    private final Duration retention;
    private final Counter published;
    private final Counter failures;
    private final AtomicLong pending = new AtomicLong();
    private final AtomicLong oldestPendingSeconds = new AtomicLong();
    private ScheduledExecutorService executor;
    private volatile boolean running;

    public ServiceOutboxRelay(JdbcClient jdbc, TransactionTemplate transactions, KafkaTemplate<String, String> kafka,
                              MeterRegistry meters, String table, int batchSize, Duration pollInterval,
                              Duration sendTimeout, Duration retention) {
        this.jdbc = jdbc;
        this.transactions = transactions;
        this.kafka = kafka;
        this.table = TransactionalOutbox.validTable(table);
        this.batchSize = batchSize;
        this.pollInterval = pollInterval;
        this.sendTimeout = sendTimeout;
        this.retention = retention;
        this.published = meters.counter("siem_outbox_published_total", "outbox", table);
        this.failures = meters.counter("siem_outbox_publish_failures_total", "outbox", table);
        Gauge.builder("siem_outbox_pending", pending, AtomicLong::get).tag("outbox", table)
                .description("Messages committed but not yet acknowledged by Kafka").register(meters);
        Gauge.builder("siem_outbox_oldest_pending_seconds", oldestPendingSeconds, AtomicLong::get).tag("outbox", table)
                .description("Age of the oldest unpublished message").register(meters);
    }

    @Override
    public void start() {
        executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "outbox-relay-" + table);
            thread.setDaemon(true);
            return thread;
        });
        long poll = pollInterval.toMillis();
        executor.scheduleWithFixedDelay(this::relay, poll, poll, TimeUnit.MILLISECONDS);
        executor.scheduleWithFixedDelay(this::housekeeping, 0, 15_000, TimeUnit.MILLISECONDS);
        running = true;
    }

    @Override
    public void stop() {
        running = false;
        if (executor != null) {
            executor.shutdown();
            try {
                // Let an in-flight batch finish so its rows are marked, rather than re-sent after restart.
                executor.awaitTermination(sendTimeout.toMillis() + 1_000, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        if (kafka.getProducerFactory() instanceof DisposableBean factory) {
            try {
                factory.destroy(); // the relay owns this producer; flush and close it
            } catch (Exception e) {
                log.debug("Closing outbox producer for {} failed: {}", table, e.getMessage());
            }
        }
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    /** Drains the backlog. Never throws: an exception would cancel the scheduled task for good. */
    void relay() {
        try {
            int sent;
            do {
                sent = relayBatch();
            } while (sent == batchSize && running);
        } catch (RuntimeException e) {
            failures.increment();
            log.warn("Outbox relay for {} failed; retrying next tick: {}", table, e.toString());
        }
    }

    /** @return number of rows published. */
    int relayBatch() {
        Integer count = transactions.execute(status -> {
            List<Row> batch = jdbc.sql("SELECT id, message_id, topic, message_key, payload, correlation_id FROM " + table
                            + " WHERE published_at IS NULL ORDER BY id LIMIT :limit FOR UPDATE SKIP LOCKED")
                    .param("limit", batchSize)
                    .query((rs, n) -> new Row(rs.getLong("id"), rs.getObject("message_id", UUID.class),
                            rs.getString("topic"), rs.getString("message_key"), rs.getString("payload"),
                            rs.getString("correlation_id")))
                    .list();
            if (batch.isEmpty()) {
                return 0;
            }
            List<CompletableFuture<SendResult<String, String>>> sends = new ArrayList<>(batch.size());
            for (Row row : batch) {
                ProducerRecord<String, String> record = new ProducerRecord<>(row.topic(), row.key(), row.payload());
                record.headers().add(new RecordHeader(TransactionalOutbox.MESSAGE_ID_HEADER,
                        row.messageId().toString().getBytes(StandardCharsets.UTF_8)));
                CorrelationId.addTo(record.headers(), row.correlationId());
                sends.add(kafka.send(record));
            }
            long deadline = System.nanoTime() + sendTimeout.toNanos();
            int ok = 0;
            for (int i = 0; i < batch.size(); i++) {
                Row row = batch.get(i);
                try {
                    sends.get(i).get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                    ok++;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (ExecutionException | TimeoutException e) {
                    failures.increment();
                    String reason = e instanceof ExecutionException && e.getCause() != null ? e.getCause().toString() : e.toString();
                    jdbc.sql("UPDATE " + table + " SET attempts = attempts + 1, last_error = :error WHERE id = :id")
                            .param("error", reason.substring(0, Math.min(reason.length(), 1000)))
                            .param("id", row.id())
                            .update();
                    log.warn("Outbox {}: publishing message {} to {} failed; will retry: {}", table, row.messageId(),
                            row.topic(), reason);
                    break;
                }
            }
            if (ok > 0) {
                jdbc.sql("UPDATE " + table + " SET published_at = :at, last_error = NULL WHERE id IN (:ids)")
                        .param("at", Timestamp.from(Instant.now()))
                        .param("ids", batch.subList(0, ok).stream().map(Row::id).toList())
                        .update();
            }
            return ok;
        });
        int sent = count == null ? 0 : count;
        published.increment(sent);
        return sent;
    }

    /** Refreshes the backlog gauges and deletes old published rows. */
    void housekeeping() {
        try {
            pending.set(jdbc.sql("SELECT COUNT(*) FROM " + table + " WHERE published_at IS NULL")
                    .query(Long.class).single());
            Timestamp oldest = jdbc.sql("SELECT MIN(created_at) FROM " + table + " WHERE published_at IS NULL")
                    .query(Timestamp.class).optional().orElse(null);
            oldestPendingSeconds.set(oldest == null ? 0 : Duration.between(oldest.toInstant(), Instant.now()).toSeconds());
            jdbc.sql("DELETE FROM " + table + " WHERE published_at IS NOT NULL AND published_at < :cutoff")
                    .param("cutoff", Timestamp.from(Instant.now().minus(retention)))
                    .update();
        } catch (RuntimeException e) {
            log.debug("Outbox housekeeping for {} failed: {}", table, e.getMessage());
        }
    }

    private record Row(long id, UUID messageId, String topic, String key, String payload, String correlationId) {
    }
}
