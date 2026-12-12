package com.enterprise.siem.incident;

import com.enterprise.siem.common.kafka.SiemKafkaErrorHandlingAutoConfiguration;
import com.enterprise.siem.common.model.SiemAlert;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.header.Header;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.kafka.KafkaContainer;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * ADR-010 end to end, in incident-service (whose listener had no input checks of its own): an alert
 * that breaks the {@code siem.alerts} contract (no rule) is dead-lettered on arrival, without retries and
 * without opening an incident, and the valid alert behind it on the same partition is still correlated.
 */
@Testcontainers
@SpringBootTest(properties = {
        "spring.kafka.listener.auto-startup=true",
        "spring.kafka.admin.auto-create=true",
        "spring.kafka.consumer.auto-offset-reset=earliest",
        // Own database: this test commits real incidents, which must not leak into the @JdbcTest classes.
        "spring.datasource.url=jdbc:tc:postgresql:16-alpine:///siem_contract_test"
})
class AlertContractIntegrationTest {

    @Container
    static final KafkaContainer KAFKA = new KafkaContainer("apache/kafka:3.7.0");

    @DynamicPropertySource
    static void kafka(DynamicPropertyRegistry registry) {
        registry.add("spring.kafka.bootstrap-servers", KAFKA::getBootstrapServers);
    }

    @Autowired
    JdbcClient jdbc;

    @Test
    void alertWithoutARuleIsDeadLetteredImmediatelyAndTheNextOneIsCorrelated() throws Exception {
        String bad = "bad-" + UUID.randomUUID();
        String good = "good-" + UUID.randomUUID();
        String now = Instant.now().toString();
        Map<String, Object> config = Map.of(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers());
        Instant sent = Instant.now();
        try (KafkaProducer<String, String> producer = new KafkaProducer<>(config, new StringSerializer(), new StringSerializer())) {
            producer.send(asDetectionSendsIt("""
                    {"id":"%s","createdAt":"%s","severity":"HIGH","status":"OPEN","eventId":"e1","schemaVersion":2}"""
                    .formatted(bad, now))).get();
            producer.send(asDetectionSendsIt("""
                    {"id":"%s","createdAt":"%s","ruleId":"SIEM-1008","ruleName":"Brute force","severity":"HIGH",
                     "eventType":"LOGIN_FAILURE","eventId":"e2","sourceIp":"203.0.113.7","status":"OPEN","schemaVersion":2}"""
                    .formatted(good, now))).get();
        }

        ConsumerRecord<String, String> dead = firstRecord("siem.alerts.DLT", bad, Duration.ofSeconds(60));
        Duration toDlt = Duration.between(sent, Instant.now());
        assertThat(dead).as("the invalid alert on siem.alerts.DLT").isNotNull();
        Header reason = dead.headers().lastHeader(SiemKafkaErrorHandlingAutoConfiguration.DLT_REASON_HEADER);
        assertThat(reason).isNotNull();
        assertThat(new String(reason.value(), StandardCharsets.UTF_8)).contains("ruleId is required");
        // The retry policy alone would take ~15 s (1+2+4+8 s backoff) before dead-lettering.
        assertThat(toDlt).as("time to dead-letter").isLessThan(Duration.ofSeconds(10));

        assertThat(linkedAlert(good, Duration.ofSeconds(30))).as("valid alert linked to an incident").isTrue();
        assertThat(jdbc.sql("SELECT COUNT(*) FROM siem_incident_alert WHERE alert_id = :id").param("id", bad)
                .query(Long.class).single()).as("invalid alert linked").isZero();
    }

    /** Same partition (same key) and the type header detection's JacksonJsonSerializer adds. */
    private static ProducerRecord<String, String> asDetectionSendsIt(String json) {
        ProducerRecord<String, String> record = new ProducerRecord<>("siem.alerts", "same-key", json);
        record.headers().add("__TypeId__", SiemAlert.class.getName().getBytes(StandardCharsets.UTF_8));
        return record;
    }

    private static ConsumerRecord<String, String> firstRecord(String topic, String containing, Duration timeout) {
        Map<String, Object> config = Map.of(
                ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers(),
                ConsumerConfig.GROUP_ID_CONFIG, "test-" + UUID.randomUUID(),
                ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest");
        try (KafkaConsumer<String, String> consumer = new KafkaConsumer<>(config, new StringDeserializer(), new StringDeserializer())) {
            consumer.subscribe(List.of(topic));
            Instant deadline = Instant.now().plus(timeout);
            while (Instant.now().isBefore(deadline)) {
                for (ConsumerRecord<String, String> record : consumer.poll(Duration.ofMillis(250))) {
                    if (record.value() != null && record.value().contains(containing)) {
                        return record;
                    }
                }
            }
        }
        return null;
    }

    private boolean linkedAlert(String id, Duration timeout) throws InterruptedException {
        Instant deadline = Instant.now().plus(timeout);
        while (Instant.now().isBefore(deadline)) {
            if (jdbc.sql("SELECT COUNT(*) FROM siem_incident_alert WHERE alert_id = :id").param("id", id).query(Long.class).single() > 0) {
                return true;
            }
            Thread.sleep(200);
        }
        return false;
    }
}
