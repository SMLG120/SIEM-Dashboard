package com.enterprise.siem.common.outbox;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.common.serialization.StringSerializer;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.kafka.core.DefaultKafkaProducerFactory;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.core.ProducerFactory;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.ObjectMapper;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/**
 * Turns on the transactional outbox for a service that sets {@code siem.outbox.table} (ADR-008).
 * The table itself is created by that service's own Flyway migration, so each service keeps owning
 * its schema.
 */
@AutoConfiguration(afterName = {
        "org.springframework.boot.jdbc.autoconfigure.JdbcClientAutoConfiguration",
        "org.springframework.boot.jdbc.autoconfigure.DataSourceTransactionManagerAutoConfiguration",
        "org.springframework.boot.kafka.autoconfigure.KafkaAutoConfiguration",
        "org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration"})
@ConditionalOnClass({JdbcClient.class, KafkaTemplate.class, ObjectMapper.class})
@ConditionalOnProperty("siem.outbox.table")
public class SiemOutboxAutoConfiguration {

    @Bean
    @ConditionalOnBean(JdbcClient.class)
    TransactionalOutbox transactionalOutbox(JdbcClient jdbc, ObjectMapper json,
                                            @Value("${siem.outbox.table}") String table) {
        return new TransactionalOutbox(jdbc, json, table);
    }

    @Bean
    @ConditionalOnBean({JdbcClient.class, ProducerFactory.class, PlatformTransactionManager.class})
    @ConditionalOnProperty(name = "siem.outbox.relay-enabled", havingValue = "true", matchIfMissing = true)
    ServiceOutboxRelay serviceOutboxRelay(JdbcClient jdbc,
                                          PlatformTransactionManager transactionManager,
                                          ProducerFactory<?, ?> producerFactory,
                                          ObjectProvider<MeterRegistry> meters,
                                          @Value("${siem.outbox.table}") String table,
                                          @Value("${siem.outbox.batch-size:200}") int batchSize,
                                          @Value("${siem.outbox.poll-interval:250ms}") Duration pollInterval,
                                          @Value("${siem.outbox.send-timeout:10s}") Duration sendTimeout,
                                          @Value("${siem.outbox.retention:7d}") Duration retention) {
        // Same connection settings as the service's producer, but the payload is already JSON text, and
        // the producer is idempotent so its own retries can't write a record twice.
        Map<String, Object> config = new HashMap<>(producerFactory.getConfigurationProperties());
        config.remove(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG);
        config.remove(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG);
        config.put(ProducerConfig.ACKS_CONFIG, "all");
        config.put(ProducerConfig.ENABLE_IDEMPOTENCE_CONFIG, true);
        KafkaTemplate<String, String> template = new KafkaTemplate<>(
                new DefaultKafkaProducerFactory<>(config, new StringSerializer(), new StringSerializer()));
        return new ServiceOutboxRelay(jdbc, new TransactionTemplate(transactionManager), template,
                meters.getIfAvailable(SimpleMeterRegistry::new), table, batchSize, pollInterval, sendTimeout, retention);
    }
}
