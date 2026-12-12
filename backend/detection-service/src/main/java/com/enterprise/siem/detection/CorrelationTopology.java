package com.enterprise.siem.detection;

import com.enterprise.siem.common.correlation.CorrelationId;
import com.enterprise.siem.common.model.SiemAlert;
import org.apache.kafka.common.serialization.Serdes;
import org.apache.kafka.streams.KafkaStreams;
import org.apache.kafka.streams.StreamsBuilder;
import org.apache.kafka.streams.errors.StreamsUncaughtExceptionHandler;
import org.apache.kafka.streams.kstream.Consumed;
import org.apache.kafka.streams.kstream.KStream;
import org.apache.kafka.streams.kstream.Produced;
import org.apache.kafka.streams.processor.PunctuationType;
import org.apache.kafka.streams.processor.api.Processor;
import org.apache.kafka.streams.processor.api.ProcessorContext;
import org.apache.kafka.streams.processor.api.Record;
import org.apache.kafka.streams.state.KeyValueIterator;
import org.apache.kafka.streams.state.KeyValueStore;
import org.apache.kafka.streams.state.Stores;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.kafka.annotation.EnableKafkaStreams;
import org.springframework.kafka.config.StreamsBuilderFactoryBean;
import org.springframework.kafka.config.StreamsBuilderFactoryBeanConfigurer;
import org.springframework.kafka.support.serializer.JacksonJsonSerde;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Stage 2 of detection (ADR-007): the stateful correlation of THRESHOLD and SEQUENCE rules.
 *
 * <pre>
 *  siem.events ──► EventConsumer (stage 1, stateless) ──► siem.detection.hits   key = ruleId|groupKey
 *                                                               │
 *                     CorrelationProcessor (this, stateful) ◄───┘   one partition = one owner
 *                       │  state store "correlation-groups" (in memory, changelog-backed)
 *                       ▼
 *                  siem.alerts
 * </pre>
 *
 * <p><b>Why this is exact with N instances:</b> every hit of one correlation group has the same key,
 * so it lands on the same partition, and Kafka Streams gives each partition (with its slice of the
 * state store) to exactly one instance. Parallelism is therefore capped by the partition count of
 * {@code siem.detection.hits}.
 *
 * <p><b>Why state survives restarts:</b> every store update is also written to a compacted changelog
 * topic. A new or restarted instance replays it before processing, then continues where the old
 * owner stopped. The store itself is in memory: the state is small (bounded per group and expired
 * after the window), and it avoids RocksDB's off-heap memory inside a 448 MB container.
 *
 * <p><b>Delivery:</b> at-least-once. A hit reprocessed after a crash is ignored because the group
 * already holds its event ID, and alert IDs are deterministic, so downstream inserts dedupe.
 */
@Configuration
@EnableKafkaStreams
public class CorrelationTopology {
    public static final String HITS_TOPIC = "siem.detection.hits";
    static final String STORE = "correlation-groups";
    private static final Logger log = LoggerFactory.getLogger(CorrelationTopology.class);

    @Bean
    KafkaStreams.StateListener correlationStateLogger() {
        return (next, previous) -> log.info("Correlation stage {} -> {}", previous, next);
    }

    @Bean
    StreamsBuilderFactoryBeanConfigurer correlationStreamsConfigurer(KafkaStreams.StateListener correlationStateLogger) {
        return factory -> {
            factory.setStateListener(correlationStateLogger);
            // Leave the consumer group on shutdown. Kafka Streams doesn't by default, so after a restart the
            // broker waited for the old member's session timeout (45 s) before handing its partitions to the
            // new one, and threshold/sequence detection stalled for that long (seen in the Compose verification).
            factory.setLeaveGroupOnClose(true);
            // A bug in one record must not stop correlation for good: log it and start a fresh thread.
            factory.setStreamsUncaughtExceptionHandler(exception -> {
                log.error("Correlation thread failed; replacing it", exception);
                return StreamsUncaughtExceptionHandler.StreamThreadExceptionResponse.REPLACE_THREAD;
            });
        };
    }

    @Bean
    KStream<String, SiemAlert> correlationPipeline(StreamsBuilder builder,
                               DetectionRuleRepository rules,
                               DetectionEngine engine,
                               DetectionMetrics metrics,
                               RecentAlertStore recentAlerts,
                               @Value("${siem.detection.expiry-interval:60s}") Duration expiryInterval,
                               @Value("${siem.detection.late-event-grace:1h}") Duration lateEventGrace) {
        JacksonJsonSerde<CorrelationHit> hitSerde = new JacksonJsonSerde<>(CorrelationHit.class).ignoreTypeHeaders();
        JacksonJsonSerde<CorrelationGroup> groupSerde = new JacksonJsonSerde<>(CorrelationGroup.class)
                .ignoreTypeHeaders().noTypeInfo();
        // Alerts keep the __TypeId__ header, like the KafkaTemplate that published them before.
        JacksonJsonSerde<SiemAlert> alertSerde = new JacksonJsonSerde<>(SiemAlert.class);

        builder.addStateStore(Stores.keyValueStoreBuilder(
                Stores.inMemoryKeyValueStore(STORE), Serdes.String(), groupSerde));
        KStream<String, SiemAlert> alerts = builder.stream(HITS_TOPIC, Consumed.with(Serdes.String(), hitSerde))
                .process(() -> new CorrelationProcessor(rules, engine, metrics, recentAlerts, expiryInterval,
                        lateEventGrace), STORE);
        alerts.to(EventConsumer.ALERTS_TOPIC, Produced.with(Serdes.String(), alertSerde));
        return alerts;
    }

    /** UP while correlating or rebalancing; DOWN once the stage has stopped or failed. */
    @Bean
    HealthIndicator correlationHealth(StreamsBuilderFactoryBean factory) {
        return () -> {
            KafkaStreams streams = factory.getKafkaStreams();
            KafkaStreams.State state = streams == null ? null : streams.state();
            Health.Builder health = state != null && (state.isRunningOrRebalancing() || state == KafkaStreams.State.CREATED)
                    ? Health.up() : Health.down();
            return health.withDetail("state", String.valueOf(state)).build();
        };
    }

    static final class CorrelationProcessor implements Processor<String, CorrelationHit, String, SiemAlert> {
        private final DetectionRuleRepository rules;
        private final DetectionEngine engine;
        private final DetectionMetrics metrics;
        private final RecentAlertStore recentAlerts;
        private final Duration expiryInterval;
        private final Duration lateEventGrace;
        private ProcessorContext<String, SiemAlert> context;
        private KeyValueStore<String, CorrelationGroup> store;

        CorrelationProcessor(DetectionRuleRepository rules, DetectionEngine engine, DetectionMetrics metrics,
                             RecentAlertStore recentAlerts, Duration expiryInterval, Duration lateEventGrace) {
            this.rules = rules;
            this.engine = engine;
            this.metrics = metrics;
            this.recentAlerts = recentAlerts;
            this.expiryInterval = expiryInterval;
            this.lateEventGrace = lateEventGrace;
        }

        @Override
        public void init(ProcessorContext<String, SiemAlert> context) {
            this.context = context;
            this.store = context.getStateStore(STORE);
            context.schedule(expiryInterval, PunctuationType.WALL_CLOCK_TIME, ignored -> expire());
        }

        @Override
        public void process(Record<String, CorrelationHit> record) {
            // Streams bypasses Spring's listener interceptor, so restore the correlation ID here for the
            // log lines below. The alert forwarded from this record keeps its headers, including the ID.
            CorrelationId.from(record.headers()).ifPresentOrElse(
                    id -> MDC.put(CorrelationId.MDC_KEY, id), () -> MDC.remove(CorrelationId.MDC_KEY));
            try {
                correlate(record);
            } finally {
                MDC.remove(CorrelationId.MDC_KEY);
            }
        }

        private void correlate(Record<String, CorrelationHit> record) {
            CorrelationHit hit = record.value();
            if (hit == null || hit.event() == null || hit.event().id() == null || hit.event().timestamp() == null) {
                log.warn("Dropping malformed correlation hit with key {}", record.key());
                return;
            }
            String key = hit.key();
            Optional<DetectionRule> rule = rules.byId(hit.ruleId()).filter(DetectionRule::enabled);
            if (rule.isEmpty() || rule.get().type() == RuleType.SINGLE) {
                store.delete(key); // rule disabled or gone: its state must not fire later
                return;
            }
            CorrelationGroup group = Optional.ofNullable(store.get(key)).orElseGet(CorrelationGroup::new);
            Optional<SiemAlert> alert = engine.correlate(group, hit, rule.get());
            store.put(key, group);
            alert.ifPresent(a -> {
                context.forward(record.withKey(a.id()).withValue(a));
                recentAlerts.add(a);
                metrics.alertGenerated(a, hit.event());
                log.info("Rule {} v{} fired for {} -> alert {}", a.ruleId(), a.ruleVersion(), hit.groupKey(), a.id());
            });
        }

        /** Deletes groups that can no longer influence an alert, so the store stays bounded. */
        private void expire() {
            Instant now = Instant.now();
            List<String> expired = new ArrayList<>();
            try (KeyValueIterator<String, CorrelationGroup> all = store.all()) {
                while (all.hasNext()) {
                    var entry = all.next();
                    String ruleId = entry.key.substring(0, entry.key.indexOf('|'));
                    int window = rules.byId(ruleId).map(DetectionEngine::windowSeconds).orElse(0);
                    if (entry.value == null || entry.value.expired(now, window, lateEventGrace)) {
                        expired.add(entry.key);
                    }
                }
            }
            expired.forEach(store::delete);
            if (!expired.isEmpty()) {
                log.debug("Expired {} correlation groups", expired.size());
            }
        }
    }
}
