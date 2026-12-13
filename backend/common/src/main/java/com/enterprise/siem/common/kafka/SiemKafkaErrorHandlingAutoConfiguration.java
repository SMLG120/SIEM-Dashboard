package com.enterprise.siem.common.kafka;

import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.header.Header;
import org.apache.kafka.common.header.internals.RecordHeader;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.apache.kafka.common.serialization.ByteArraySerializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.kafka.core.KafkaOperations;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.core.ProducerFactory;
import org.springframework.kafka.listener.CommonErrorHandler;
import org.springframework.kafka.listener.DeadLetterPublishingRecoverer;
import org.springframework.kafka.listener.DefaultErrorHandler;
import org.springframework.kafka.support.serializer.JacksonJsonSerializer;
import org.springframework.util.backoff.ExponentialBackOff;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Shared consumer error policy for every service that listens to Kafka.
 *
 * <ul>
 *   <li>Failed records are retried in place with exponential backoff (1s, 2s, 4s, 8s; about 15s total),
 *   so a short database or broker blip doesn't lose data.</li>
 *   <li>After the retries, the record is published to {@code <topic>.DLT} together with the
 *   exception headers Spring adds ({@code kafka_dlt-exception-message} etc.). Only then is the
 *   offset committed, so a failing record is never silently skipped.</li>
 *   <li>Records that can never succeed (deserialization failures, invalid payloads) go to the DLT
 *   immediately without retries.</li>
 * </ul>
 *
 * Services opt in simply by having spring-kafka on the classpath. Boot's listener container
 * factory picks up the {@link CommonErrorHandler} bean.
 */
@AutoConfiguration(afterName = "org.springframework.boot.kafka.autoconfigure.KafkaAutoConfiguration")
@ConditionalOnClass(KafkaTemplate.class)
public class SiemKafkaErrorHandlingAutoConfiguration {
    public static final String DLT_SUFFIX = ".DLT";
    public static final String DLT_REASON_HEADER = "siem-dlt-reason";
    private static final Logger log = LoggerFactory.getLogger(SiemKafkaErrorHandlingAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean(CommonErrorHandler.class)
    @ConditionalOnBean(ProducerFactory.class)
    DefaultErrorHandler siemKafkaErrorHandler(
            ProducerFactory<Object, Object> producerFactory,
            @Value("${siem.kafka.retry.initial-interval-ms:1000}") long initialInterval,
            @Value("${siem.kafka.retry.max-elapsed-ms:15000}") long maxElapsed,
            ObjectProvider<MeterRegistry> meters) {
        MeterRegistry registry = meters.getIfAvailable();

        // One template per value shape, independent of the service's own producer settings (a consumer-only
        // service has a String-serializing producer, which cannot write the objects it consumed):
        //   byte[]  - deserialization failures arrive as raw bytes and are republished unchanged
        //   String  - services that consume raw JSON text (audit) republish it verbatim
        //   Object  - typed payloads (SecurityEvent, SiemAlert, ...) are written as JSON
        Map<Class<?>, KafkaOperations<?, ?>> templates = new LinkedHashMap<>();
        templates.put(byte[].class, template(producerFactory, ByteArraySerializer.class));
        templates.put(String.class, template(producerFactory, StringSerializer.class));
        templates.put(Object.class, template(producerFactory, JacksonJsonSerializer.class));

        DeadLetterPublishingRecoverer recoverer = new DeadLetterPublishingRecoverer(templates,
                // Partition -1 lets the producer choose, so DLT partition counts needn't match the source topic.
                (record, ex) -> new TopicPartition(record.topic() + DLT_SUFFIX, -1));
        // Spring's own kafka_dlt-exception-message holds the outermost message, which for a deserialization
        // failure is only "failed to deserialize". The root cause (e.g. which contract field is missing) goes in
        // siem-dlt-reason so an operator reading the DLT sees why without parsing a stack trace.
        recoverer.setHeadersFunction((record, ex) -> {
            Throwable cause = NestedExceptionUtils.getMostSpecificCause(ex);
            String reason = cause.getClass().getSimpleName() + ": " + cause.getMessage();
            return new RecordHeaders(new Header[]{new RecordHeader(DLT_REASON_HEADER,
                    reason.substring(0, Math.min(reason.length(), 1_000)).getBytes(StandardCharsets.UTF_8))});
        });

        ExponentialBackOff backOff = new ExponentialBackOff(initialInterval, 2.0);
        backOff.setMaxInterval(8_000);
        backOff.setMaxElapsedTime(maxElapsed);

        DefaultErrorHandler handler = new DefaultErrorHandler((record, ex) -> {
            Throwable cause = NestedExceptionUtils.getMostSpecificCause(ex);
            log.error("Sending record {}-{}@{} to {}{} after failure: {}: {}", record.topic(), record.partition(),
                    record.offset(), record.topic(), DLT_SUFFIX, cause.getClass().getSimpleName(), cause.getMessage());
            recoverer.accept(record, ex);
            // A dead-lettered record is data the service did not process: worth an alert (Phase 4).
            if (registry != null) {
                Counter.builder("siem_kafka_dead_lettered_total").tag("topic", record.topic())
                        .description("Records sent to <topic>.DLT after failing processing")
                        .register(registry).increment();
            }
        }, backOff);
        handler.addNotRetryableExceptions(IllegalArgumentException.class, NonRetryableRecordException.class);
        handler.setCommitRecovered(true);
        return handler;
    }

    private static KafkaTemplate<Object, Object> template(ProducerFactory<Object, Object> factory, Class<?> valueSerializer) {
        return new KafkaTemplate<>(factory, Map.of(
                ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class,
                ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, valueSerializer));
    }
}
