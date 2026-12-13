package com.enterprise.siem.detection;

import com.enterprise.siem.common.correlation.CorrelationId;
import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.SecurityEvent;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.ConsumerGroupDescription;
import org.apache.kafka.clients.admin.OffsetSpec;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.apache.kafka.common.utils.Utils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.kafka.support.serializer.JacksonJsonSerializer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.kafka.KafkaContainer;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Detection must give the same answer however many instances run and across restarts (ADR-007).
 *
 * <p>Uses rule SIEM-1008: 5 LOGIN_FAILURE events from one source IP within 300 s. Events are keyed by
 * event ID on {@code siem.events}, exactly as the ingestion outbox publishes them, and the IDs are
 * chosen so the attack is spread over all three partitions.
 */
@Testcontainers
class DistributedDetectionIntegrationTest {

    private static final String RULE = "SIEM-1008";
    private static final int EVENTS_PARTITIONS = 3;
    private static final String DETECTION_GROUP = "detection-service";
    /** The Kafka Streams application.id of the stateful stage (ADR-007); absent before that change. */
    private static final String CORRELATION_GROUP = "detection-correlation";
    private static final String HITS_TOPIC = "siem.detection.hits";

    @Container
    static final KafkaContainer KAFKA = new KafkaContainer("apache/kafka:3.7.0")
            .withEnv("KAFKA_NUM_PARTITIONS", String.valueOf(EVENTS_PARTITIONS));

    @TempDir
    Path stateRoot;

    private final List<ConfigurableApplicationContext> instances = new ArrayList<>();

    @BeforeAll
    static void createEventsTopic() throws Exception {
        try (Admin admin = admin()) {
            admin.createTopics(List.of(new org.apache.kafka.clients.admin.NewTopic(
                    EventConsumer.EVENTS_TOPIC, EVENTS_PARTITIONS, (short) 1))).all().get();
        }
    }

    @AfterEach
    void stopInstances() {
        instances.forEach(ConfigurableApplicationContext::close);
        instances.clear();
    }

    /** Control: proves the harness itself can observe an alert (one instance, no restart). */
    @Test
    void bruteForceOnOneInstanceFiresExactlyOnce() throws Exception {
        start("solo");
        awaitGroupMembers(DETECTION_GROUP, 1);

        String ip = "203.0.113.70";
        sendLoginFailures(ip, keysSpreadOverPartitions(5));

        assertThat(awaitAlerts(ip)).as("alerts for %s from %s", RULE, ip).hasSize(1)
                // F4: the ID crossed stage 1, siem.detection.hits and the Streams stage to the alert.
                .allSatisfy(alert -> assertThat(alert).endsWith(" correlationId=trace-" + ip));
    }

    @Test
    void bruteForceSpreadOverTwoInstancesFiresExactlyOnce() throws Exception {
        start("a");
        start("b");
        awaitGroupMembers(DETECTION_GROUP, 2);

        String ip = "203.0.113.71";
        sendLoginFailures(ip, keysSpreadOverPartitions(5));

        assertThat(awaitAlerts(ip)).as("alerts for %s from %s", RULE, ip).hasSize(1);
    }

    @Test
    void restartInTheMiddleOfAnAttackKeepsTheCount() throws Exception {
        start("first");
        String ip = "203.0.113.72";
        sendLoginFailures(ip, keysSpreadOverPartitions(3));
        awaitCaughtUp();

        // Simulate a redeploy onto a fresh container: the process and its local state are gone.
        instances.removeFirst().close();
        start("second");
        sendLoginFailures(ip, keysSpreadOverPartitions(2));

        assertThat(awaitAlerts(ip)).as("alerts for %s from %s", RULE, ip).hasSize(1);
    }

    // ---------------------------------------------------------------------------------------------

    private void start(String name) {
        // Command-line arguments: they outrank application.yml (builder "properties" are only defaults)
        // and the test config/application.yml, which keeps other context tests broker-free.
        instances.add(new SpringApplicationBuilder(DetectionServiceApplication.class).run(
                "--server.port=0",
                "--spring.kafka.bootstrap-servers=" + KAFKA.getBootstrapServers(),
                "--spring.kafka.listener.auto-startup=true",
                "--spring.kafka.admin.auto-create=true",
                "--spring.kafka.streams.auto-startup=true",
                "--siem.detection.state-dir=" + stateRoot.resolve(name),
                "--spring.kafka.streams.properties.commit.interval.ms=200"));
    }

    /** Event IDs whose Kafka partitions (default partitioner: murmur2 of the key) cover every partition. */
    private static List<String> keysSpreadOverPartitions(int count) {
        List<String> keys = new ArrayList<>();
        int next = 0;
        while (keys.size() < count) {
            String key = UUID.randomUUID().toString();
            if (partition(key) == next % EVENTS_PARTITIONS) {
                keys.add(key);
                next++;
            }
        }
        return keys;
    }

    private static int partition(String key) {
        return Utils.toPositive(Utils.murmur2(key.getBytes(StandardCharsets.UTF_8))) % EVENTS_PARTITIONS;
    }

    private static void sendLoginFailures(String ip, List<String> eventIds) throws Exception {
        Map<String, Object> config = Map.of(
                ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers(),
                ProducerConfig.ACKS_CONFIG, "all");
        try (KafkaProducer<String, SecurityEvent> producer =
                     new KafkaProducer<>(config, new StringSerializer(), new JacksonJsonSerializer<>())) {
            Instant now = Instant.now();
            for (int i = 0; i < eventIds.size(); i++) {
                SecurityEvent event = new SecurityEvent(eventIds.get(i), now.plusMillis(i), "LOGIN_FAILURE",
                        EventSeverity.MEDIUM, "AUTHENTICATION", ip, "vpn-gw", null, null, "victim",
                        "synthetic test event", SecurityEvent.CURRENT_SCHEMA_VERSION, Map.of());
                ProducerRecord<String, SecurityEvent> record = new ProducerRecord<>(EventConsumer.EVENTS_TOPIC, event.id(), event);
                record.headers().add(CorrelationId.KAFKA_HEADER, ("trace-" + ip).getBytes(StandardCharsets.UTF_8));
                producer.send(record).get();
            }
        }
    }

    /** Collects alerts for the rule and IP: waits for the first, then keeps listening for duplicates. */
    private static List<String> awaitAlerts(String ip) {
        Map<String, Object> config = Map.of(
                ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers(),
                ConsumerConfig.GROUP_ID_CONFIG, "test-" + UUID.randomUUID(),
                ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest");
        List<String> alerts = new ArrayList<>();
        try (KafkaConsumer<String, String> consumer =
                     new KafkaConsumer<>(config, new StringDeserializer(), new StringDeserializer())) {
            consumer.subscribe(List.of(EventConsumer.ALERTS_TOPIC));
            Instant deadline = Instant.now().plusSeconds(60);
            Instant quietUntil = null;
            while (Instant.now().isBefore(quietUntil != null ? quietUntil : deadline)) {
                for (ConsumerRecord<String, String> record : consumer.poll(Duration.ofMillis(500))) {
                    if (record.value().contains("\"ruleId\":\"" + RULE + "\"")
                            && record.value().contains("\"sourceIp\":\"" + ip + "\"")) {
                        alerts.add(record.key() + " correlationId=" + CorrelationId.from(record.headers()).orElse("none"));
                        if (quietUntil == null) {
                            quietUntil = Instant.now().plusSeconds(8);
                        }
                    }
                }
            }
        }
        return alerts;
    }

    private static void awaitGroupMembers(String group, int members) throws Exception {
        try (Admin admin = admin()) {
            Instant deadline = Instant.now().plusSeconds(60);
            while (Instant.now().isBefore(deadline)) {
                ConsumerGroupDescription description =
                        admin.describeConsumerGroups(List.of(group)).all().get().get(group);
                if (description.members().size() == members
                        && description.members().stream().allMatch(m -> !m.assignment().topicPartitions().isEmpty())) {
                    return;
                }
                Thread.sleep(250);
            }
        }
        throw new AssertionError(group + " did not reach " + members + " members with assignments");
    }

    /** Waits until every detection consumer group has committed up to the end of its input topic. */
    private static void awaitCaughtUp() throws Exception {
        try (Admin admin = admin()) {
            Set<String> topics = admin.listTopics().names().get();
            Map<String, String> groups = new HashMap<>(Map.of(DETECTION_GROUP, EventConsumer.EVENTS_TOPIC));
            if (topics.contains(HITS_TOPIC)) {
                groups.put(CORRELATION_GROUP, HITS_TOPIC);
            }
            Instant deadline = Instant.now().plusSeconds(60);
            while (Instant.now().isBefore(deadline)) {
                boolean caughtUp = true;
                for (Map.Entry<String, String> entry : groups.entrySet()) {
                    caughtUp &= lag(admin, entry.getKey(), entry.getValue()) == 0;
                }
                if (caughtUp) {
                    return;
                }
                Thread.sleep(250);
            }
        }
        throw new AssertionError("detection did not catch up with its input topics");
    }

    private static long lag(Admin admin, String group, String topic) throws Exception {
        Map<TopicPartition, OffsetAndMetadata> committed =
                admin.listConsumerGroupOffsets(group).partitionsToOffsetAndMetadata().get();
        List<TopicPartition> partitions = admin.describeTopics(List.of(topic)).allTopicNames().get().get(topic)
                .partitions().stream().map(p -> new TopicPartition(topic, p.partition())).toList();
        Map<TopicPartition, Long> ends = admin.listOffsets(partitions.stream()
                        .collect(Collectors.toMap(Function.identity(), ignored -> OffsetSpec.latest())))
                .all().get().entrySet().stream()
                .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().offset()));
        long lag = 0;
        for (TopicPartition partition : partitions) {
            OffsetAndMetadata offset = committed.get(partition);
            lag += ends.get(partition) - (offset == null ? 0 : offset.offset());
        }
        return lag;
    }

    private static Admin admin() {
        return Admin.create(Map.of(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers()));
    }
}
