package com.enterprise.siem.common.kafka;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.MultiGauge;
import io.micrometer.core.instrument.Tags;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.ListConsumerGroupOffsetsSpec;
import org.apache.kafka.clients.admin.ListOffsetsResult;
import org.apache.kafka.clients.admin.OffsetSpec;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.common.TopicPartition;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * Publishes how far each of this service's consumer groups is behind, per partition:
 * {@code siem_kafka_consumer_lag{group,topic,partition}} = latest offset - committed offset.
 *
 * <p>This is the number {@code kafka-consumer-groups --describe} shows. It is measured from
 * <em>committed</em> offsets, so records fetched but not yet processed still count, and a listener that is
 * stuck (or retrying a failing record) shows growing lag. It comes from the service's existing admin
 * connection, so no extra exporter container is needed. Caveats:
 * <ul>
 *   <li>A partition appears once its group has committed an offset there.</li>
 *   <li>With several replicas, every replica reports the same group; aggregate with {@code max by}.</li>
 *   <li>If the service is down the series disappear; {@code up == 0} covers that case.</li>
 * </ul>
 */
public class ConsumerLagMonitor implements SmartLifecycle {
    private static final Logger log = LoggerFactory.getLogger(ConsumerLagMonitor.class);

    private final Supplier<Collection<String>> groups;
    private final Map<String, Object> adminConfig;
    private final Duration interval;
    private final MultiGauge lag;
    private final Counter failures;
    private final AtomicLong lastSuccessEpochSeconds = new AtomicLong();
    private ScheduledExecutorService executor;
    private Admin admin;
    private volatile boolean running;

    public ConsumerLagMonitor(Supplier<Collection<String>> groups, Map<String, Object> adminConfig, MeterRegistry meters,
                              Duration interval) {
        this.groups = groups;
        this.interval = interval;
        Map<String, Object> config = new HashMap<>(adminConfig);
        long timeoutMs = Math.max(1_000, Math.min(interval.toMillis(), 10_000));
        config.put(AdminClientConfig.REQUEST_TIMEOUT_MS_CONFIG, (int) timeoutMs);
        config.put(AdminClientConfig.DEFAULT_API_TIMEOUT_MS_CONFIG, (int) timeoutMs);
        this.adminConfig = config;
        this.lag = MultiGauge.builder("siem_kafka_consumer_lag")
                .description("Records not yet committed by the consumer group (latest offset - committed offset)")
                .register(meters);
        this.failures = meters.counter("siem_kafka_consumer_lag_check_failures_total");
        Gauge.builder("siem_kafka_consumer_lag_last_success_timestamp_seconds", lastSuccessEpochSeconds, AtomicLong::get)
                .description("When lag was last measured successfully (Unix time); stale means the numbers are old")
                .register(meters);
    }

    @Override
    public void start() {
        executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "kafka-lag-monitor");
            thread.setDaemon(true);
            return thread;
        });
        executor.scheduleWithFixedDelay(this::check, interval.toMillis(), interval.toMillis(), TimeUnit.MILLISECONDS);
        running = true;
    }

    @Override
    public void stop() {
        running = false;
        if (executor != null) {
            executor.shutdownNow();
        }
        if (admin != null) {
            admin.close(Duration.ofSeconds(2));
        }
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    /** One measurement. Never throws: an exception would cancel the schedule. */
    void check() {
        try {
            Set<String> groupIds = new LinkedHashSet<>();
            for (String group : groups.get()) {
                if (group != null && !group.isBlank()) {
                    groupIds.add(group);
                }
            }
            if (groupIds.isEmpty()) {
                // Nothing to measure (e.g. ingestion-service has no consumers) is a successful check, not a
                // stale one: otherwise SiemConsumerLagUnknown would fire for such a service forever.
                lastSuccessEpochSeconds.set(System.currentTimeMillis() / 1000);
                return;
            }
            if (admin == null) {
                admin = Admin.create(adminConfig);
            }
            Map<String, ListConsumerGroupOffsetsSpec> specs = new LinkedHashMap<>();
            groupIds.forEach(group -> specs.put(group, new ListConsumerGroupOffsetsSpec()));
            Map<String, Map<TopicPartition, OffsetAndMetadata>> committed = admin.listConsumerGroupOffsets(specs).all().get();

            Map<TopicPartition, OffsetSpec> latestRequest = new HashMap<>();
            committed.values().forEach(offsets -> offsets.forEach((partition, offset) -> {
                if (offset != null) {
                    latestRequest.put(partition, OffsetSpec.latest());
                }
            }));
            Map<TopicPartition, ListOffsetsResult.ListOffsetsResultInfo> latest =
                    latestRequest.isEmpty() ? Map.of() : admin.listOffsets(latestRequest).all().get();

            List<MultiGauge.Row<?>> rows = new ArrayList<>();
            committed.forEach((group, offsets) -> offsets.forEach((partition, offset) -> {
                ListOffsetsResult.ListOffsetsResultInfo end = latest.get(partition);
                if (offset != null && end != null) {
                    rows.add(MultiGauge.Row.of(Tags.of("group", group, "topic", partition.topic(),
                            "partition", Integer.toString(partition.partition())), Math.max(0, end.offset() - offset.offset())));
                }
            }));
            lag.register(rows, true); // overwrite: partitions no longer reported disappear
            lastSuccessEpochSeconds.set(System.currentTimeMillis() / 1000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            failures.increment();
            log.debug("Consumer lag check failed: {}", e.toString());
        }
    }
}
