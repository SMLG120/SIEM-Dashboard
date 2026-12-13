package com.enterprise.siem.alert;

import com.enterprise.siem.common.correlation.CorrelationId;
import com.enterprise.siem.common.model.AlertStatus;
import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.SiemAlert;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.kafka.KafkaContainer;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * An analyst action must reach the central audit log even if Kafka cannot take the write when the
 * action commits (audit finding F2, ADR-008).
 *
 * <p>The outage is made deterministic: the broker does not auto-create topics and {@code siem.audit}
 * does not exist yet, so the producer cannot get metadata and the send fails cleanly, without any
 * bytes reaching the broker. (Pausing the container is not reliable on Docker Desktop: its port proxy
 * buffers the paused connection and the "failed" write lands after unpausing.) The test then creates
 * the topic, as if Kafka recovered. A fire-and-forget send has given up by then; a durable outbox
 * delivers the record.
 */
@Testcontainers
@SpringBootTest(properties = {
        "spring.kafka.admin.auto-create=false",
        // Fail fast while the topic is missing, so "lost" is decided within the test's time budget.
        "spring.kafka.producer.properties.max.block.ms=3000",
        "spring.kafka.producer.properties.request.timeout.ms=2000",
        "spring.kafka.producer.properties.delivery.timeout.ms=5000",
        "spring.kafka.producer.properties.linger.ms=0",
        "siem.outbox.poll-interval=200ms",
        "siem.outbox.send-timeout=5s"
})
class AuditDeliveryIntegrationTest {

    @Container
    static final KafkaContainer KAFKA = new KafkaContainer("apache/kafka:3.7.0")
            .withEnv("KAFKA_AUTO_CREATE_TOPICS_ENABLE", "false");

    @DynamicPropertySource
    static void kafka(DynamicPropertyRegistry registry) {
        registry.add("spring.kafka.bootstrap-servers", KAFKA::getBootstrapServers);
    }

    @Autowired
    AlertService alerts;

    @Test
    void acknowledgementCommittedDuringABrokerOutageReachesTheAuditTopic() throws Exception {
        String alertId = "audit-outbox-" + UUID.randomUUID();
        alerts.record(new SiemAlert(alertId, Instant.now(), "SIEM-1008", "Brute force", "test", EventSeverity.HIGH,
                "LOGIN_FAILURE", "EVT-" + alertId, "203.0.113.80", "victim", AlertStatus.OPEN));

        // As inside an HTTP request: the ID must survive the outage and the relay's later send (F4).
        org.slf4j.MDC.put(CorrelationId.MDC_KEY, "trace-audit-0001");
        try {
            alerts.transition(alertId, AlertStatus.ACKNOWLEDGED, "sam.analyst", "triaging");
        } finally {
            org.slf4j.MDC.remove(CorrelationId.MDC_KEY);
        }
        Thread.sleep(6_000); // longer than max.block.ms: an in-memory send has given up by now

        try (Admin admin = Admin.create(Map.of(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers()))) {
            admin.createTopics(List.of(new NewTopic(AlertService.AUDIT_TOPIC, 3, (short) 1))).all().get();
        }

        assertThat(auditRecordsFor(alertId, Duration.ofSeconds(60)))
                .as("siem.audit records for %s", alertId)
                .anySatisfy(json -> assertThat(json).contains("\"action\":\"ACKNOWLEDGED\"")
                        .contains("\"actor\":\"sam.analyst\"")
                        .endsWith(" correlationId=trace-audit-0001"));
    }

    /** Polls siem.audit until a record for the alert with the ACKNOWLEDGED action arrives, or the timeout. */
    private static List<String> auditRecordsFor(String alertId, Duration timeout) {
        Map<String, Object> config = Map.of(
                ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers(),
                ConsumerConfig.GROUP_ID_CONFIG, "test-" + UUID.randomUUID(),
                ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest");
        List<String> found = new ArrayList<>();
        try (KafkaConsumer<String, String> consumer =
                     new KafkaConsumer<>(config, new StringDeserializer(), new StringDeserializer())) {
            consumer.subscribe(List.of(AlertService.AUDIT_TOPIC));
            Instant deadline = Instant.now().plus(timeout);
            while (Instant.now().isBefore(deadline)) {
                for (ConsumerRecord<String, String> record : consumer.poll(Duration.ofMillis(500))) {
                    if (alertId.equals(record.key())) {
                        found.add(record.value() + " correlationId=" + CorrelationId.from(record.headers()).orElse("none"));
                    }
                }
                if (found.stream().anyMatch(json -> json.contains("\"action\":\"ACKNOWLEDGED\""))) {
                    break;
                }
            }
        }
        return found;
    }
}
