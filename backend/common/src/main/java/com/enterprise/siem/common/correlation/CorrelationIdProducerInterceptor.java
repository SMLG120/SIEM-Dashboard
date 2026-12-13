package com.enterprise.siem.common.correlation;

import org.apache.kafka.clients.producer.ProducerInterceptor;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.clients.producer.RecordMetadata;

import java.util.Map;

/**
 * Copies the sending thread's correlation ID into every outgoing record. Kafka calls
 * {@link #onSend} synchronously on the thread that calls {@code send}, so the MDC is the caller's.
 */
public class CorrelationIdProducerInterceptor implements ProducerInterceptor<Object, Object> {
    @Override
    public ProducerRecord<Object, Object> onSend(ProducerRecord<Object, Object> record) {
        CorrelationId.current().ifPresent(id -> CorrelationId.addTo(record.headers(), id));
        return record;
    }

    @Override
    public void onAcknowledgement(RecordMetadata metadata, Exception exception) {
    }

    @Override
    public void close() {
    }

    @Override
    public void configure(Map<String, ?> configs) {
    }
}
