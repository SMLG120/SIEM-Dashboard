package com.enterprise.siem.common.kafka;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Metrics;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.kafka.core.KafkaAdmin;
import org.springframework.kafka.listener.ListenerContainerRegistry;
import org.springframework.kafka.listener.MessageListenerContainer;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * Consumer lag for every service with Kafka listeners (see {@link ConsumerLagMonitor}). The groups are the
 * service's own {@code @KafkaListener} groups, plus {@code siem.kafka.lag.extra-groups} for consumers that
 * are not listener containers, such as a Kafka Streams application ID. Turn off with
 * {@code siem.kafka.lag.enabled=false}.
 */
@AutoConfiguration(afterName = "org.springframework.boot.kafka.autoconfigure.KafkaAutoConfiguration")
@ConditionalOnClass({KafkaAdmin.class, MeterRegistry.class})
@ConditionalOnBean(KafkaAdmin.class)
@ConditionalOnProperty(name = "siem.kafka.lag.enabled", havingValue = "true", matchIfMissing = true)
public class SiemConsumerLagAutoConfiguration {

    @Bean
    ConsumerLagMonitor consumerLagMonitor(KafkaAdmin kafkaAdmin,
                                          ObjectProvider<ListenerContainerRegistry> registries,
                                          ObjectProvider<MeterRegistry> meters,
                                          @Value("${siem.kafka.lag.extra-groups:}") List<String> extraGroups,
                                          @Value("${siem.kafka.lag.interval:30s}") Duration interval) {
        return new ConsumerLagMonitor(() -> {
            Collection<String> groups = new ArrayList<>(extraGroups);
            registries.orderedStream().forEach(registry -> {
                for (MessageListenerContainer container : registry.getAllListenerContainers()) {
                    groups.add(container.getGroupId());
                }
            });
            return groups;
        }, kafkaAdmin.getConfigurationProperties(), meters.getIfAvailable(() -> Metrics.globalRegistry), interval);
    }
}
