package com.enterprise.siem.ingestion;

import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.SecurityEvent;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.kafka.KafkaContainer;
import tools.jackson.databind.ObjectMapper;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * F8 benchmark: how fast the outbox relay drains a backlog into Kafka. Opt-in, because it measures
 * rather than checks: {@code mvn -pl backend/ingestion-service test -Dtest=OutboxRelayBenchmarkTest
 * -Dsiem.benchmark=true}. Uses a real broker (Testcontainers) and PostgreSQL; prints events/s per run.
 */
@Testcontainers
@EnabledIfSystemProperty(named = "siem.benchmark", matches = "true")
@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:tc:postgresql:16-alpine:///siem_relay_benchmark",
        "spring.kafka.admin.auto-create=true",
        "siem.outbox.relay-enabled=false" // the benchmark drives the relay itself
})
class OutboxRelayBenchmarkTest {
    private static final int EVENTS = Integer.getInteger("siem.benchmark.events", 5_000);
    private static final int RUNS = Integer.getInteger("siem.benchmark.runs", 3);

    @Container
    @ServiceConnection
    static final KafkaContainer KAFKA = new KafkaContainer("apache/kafka:3.7.0");

    @Autowired OutboxRepository outbox;
    @Autowired KafkaTemplate<String, SecurityEvent> kafka;
    @Autowired ObjectMapper json;
    @Autowired TransactionTemplate transactions;
    @Autowired JdbcClient jdbc;

    @Test
    void drainBacklog() {
        OutboxRelay relay = new OutboxRelay(outbox, kafka, json, transactions, new SimpleMeterRegistry(), 200,
                Duration.ofSeconds(10));
        fill(500);
        drain(relay); // warm-up: connections, metadata, JIT
        for (int run = 1; run <= RUNS; run++) {
            fill(EVENTS);
            long start = System.nanoTime();
            drain(relay);
            double seconds = (System.nanoTime() - start) / 1e9;
            System.out.printf("F8-BENCHMARK run=%d events=%d seconds=%.2f events_per_second=%.0f%n",
                    run, EVENTS, seconds, EVENTS / seconds);
            assertThat(outbox.pendingCount()).isZero();
        }
    }

    private static void drain(OutboxRelay relay) {
        while (relay.relayBatch() > 0) {
            // keep going until the backlog is empty
        }
    }

    private void fill(int count) {
        transactions.executeWithoutResult(status -> {
            Instant now = Instant.now();
            for (int i = 0; i < count; i++) {
                String id = UUID.randomUUID().toString();
                SecurityEvent event = new SecurityEvent(id, now, "LOGIN_FAILURE", EventSeverity.MEDIUM, "AUTHENTICATION",
                        "198.51.100." + (i % 250), "vpn-gw", null, null, "user" + (i % 50), "benchmark event",
                        SecurityEvent.CURRENT_SCHEMA_VERSION, Map.of());
                outbox.append(id, EventIngestService.EVENTS_TOPIC, id, json.writeValueAsString(event), now);
            }
        });
    }
}
