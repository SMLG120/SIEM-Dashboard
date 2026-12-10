package com.enterprise.siem.detection;

import com.enterprise.siem.common.kafka.SiemKafkaErrorHandlingAutoConfiguration;
import org.apache.kafka.clients.admin.NewTopic;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.kafka.config.TopicBuilder;

@Configuration
public class DetectionKafkaConfig {
    @Bean
    DetectionEngine detectionEngine() {
        return new DetectionEngine();
    }

    @Bean
    NewTopic alertsTopic() {
        return TopicBuilder.name(EventConsumer.ALERTS_TOPIC)
                .partitions(3)
                .replicas(1)
                .build();
    }

    /**
     * Stage 1 to stage 2 of detection (ADR-007), keyed by rule and correlation group. The partition count
     * is the ceiling on correlation parallelism: at most this many instances do useful stateful work.
     * Raising it later re-maps keys to partitions, so do it with detection stopped (state then rebuilds
     * from new hits). Hits only need to outlive a restart, not to be replayed; state is in the changelog.
     */
    @Bean
    NewTopic correlationHitsTopic(@Value("${siem.detection.hits-partitions:6}") int partitions) {
        return TopicBuilder.name(CorrelationTopology.HITS_TOPIC)
                .partitions(partitions)
                .replicas(1)
                .config("retention.ms", String.valueOf(24L * 3600 * 1000))
                .build();
    }

    @Bean
    NewTopic eventsDeadLetterTopic() {
        // Failed or malformed events land here after retries; retained 14 days for inspection/replay.
        return TopicBuilder.name(EventConsumer.EVENTS_TOPIC + SiemKafkaErrorHandlingAutoConfiguration.DLT_SUFFIX)
                .partitions(1)
                .replicas(1)
                .config("retention.ms", String.valueOf(14L * 24 * 3600 * 1000))
                .build();
    }

    @Bean
    NewTopic rulesTopic() {
        // Rule changes are replayed on startup, so they must never expire.
        return TopicBuilder.name(RuleChangeConsumer.RULES_TOPIC)
                .partitions(RuleChangeConsumer.RULES_PARTITIONS)
                .replicas(1)
                .config("retention.ms", "-1")
                .build();
    }
}
