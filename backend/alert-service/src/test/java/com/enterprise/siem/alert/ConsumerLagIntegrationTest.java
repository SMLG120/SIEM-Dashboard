package com.enterprise.siem.alert;

import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.serialization.StringSerializer;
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
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Consumer lag = latest offset - committed offset, per group and partition, published as
 * {@code siem_kafka_consumer_lag}. The listener stays stopped and the group's committed offset is set
 * directly, so the expected lag is exact.
 */
@Testcontainers
@SpringBootTest(properties = {
        "spring.kafka.admin.auto-create=false",
        "siem.kafka.lag.interval=300ms"
})
class ConsumerLagIntegrationTest {
    private static final String GROUP = "alert-service";
    private static final TopicPartition PARTITION = new TopicPartition("siem.alerts", 0);

    @Container
    static final KafkaContainer KAFKA = new KafkaContainer("apache/kafka:3.7.0");

    @DynamicPropertySource
    static void kafka(DynamicPropertyRegistry registry) {
        registry.add("spring.kafka.bootstrap-servers", KAFKA::getBootstrapServers);
    }

    @Autowired
    MeterRegistry meters;

    @Test
    void lagFollowsTheGroupsCommittedOffset() throws Exception {
        try (Admin admin = Admin.create(Map.of(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers()));
             KafkaProducer<String, String> producer = new KafkaProducer<>(
                     Map.of(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers()),
                     new StringSerializer(), new StringSerializer())) {
            admin.createTopics(List.of(new NewTopic(PARTITION.topic(), 1, (short) 1))).all().get();
            for (int i = 0; i < 5; i++) {
                producer.send(new ProducerRecord<>(PARTITION.topic(), 0, "k", "{}")).get();
            }

            commit(admin, 1);
            assertThat(awaitLag(4)).as("lag after committing offset 1 of 5").isEqualTo(4);

            // The names dashboards and alert rules will use, exactly as Prometheus scrapes them.
            assertThat(((PrometheusMeterRegistry) meters).scrape())
                    .contains("siem_kafka_consumer_lag{group=\"alert-service\",partition=\"0\",topic=\"siem.alerts\"} 4.0")
                    .contains("siem_kafka_consumer_lag_last_success_timestamp_seconds ")
                    .contains("siem_kafka_consumer_lag_check_failures_total ");

            commit(admin, 5);
            assertThat(awaitLag(0)).as("lag after catching up").isEqualTo(0);
        }
    }

    private static void commit(Admin admin, long offset) throws Exception {
        admin.alterConsumerGroupOffsets(GROUP, Map.of(PARTITION, new OffsetAndMetadata(offset))).all().get();
    }

    /** Waits for the gauge to show {@code expected}; returns the last value seen (or -1 if absent). */
    private double awaitLag(double expected) throws InterruptedException {
        Instant deadline = Instant.now().plusSeconds(20);
        double last = -1;
        while (Instant.now().isBefore(deadline)) {
            Gauge gauge = meters.find("siem_kafka_consumer_lag")
                    .tags("group", GROUP, "topic", PARTITION.topic(), "partition", "0").gauge();
            if (gauge != null) {
                last = gauge.value();
                if (last == expected) {
                    return last;
                }
            }
            Thread.sleep(Duration.ofMillis(200));
        }
        return last;
    }
}
