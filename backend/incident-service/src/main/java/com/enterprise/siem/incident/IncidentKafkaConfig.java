package com.enterprise.siem.incident;

import org.apache.kafka.clients.admin.NewTopic;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.kafka.config.TopicBuilder;


@Configuration
public class IncidentKafkaConfig {
    public static final String INCIDENTS_TOPIC = "siem.incidents";

    @Bean
    NewTopic incidentsTopic() {
        return TopicBuilder.name(INCIDENTS_TOPIC)
                .partitions(3)
                .replicas(1)
                .build();
    }
}
