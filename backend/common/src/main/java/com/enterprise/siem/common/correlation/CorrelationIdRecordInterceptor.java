package com.enterprise.siem.common.correlation;

import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.slf4j.MDC;
import org.springframework.kafka.listener.RecordInterceptor;

/**
 * Restores a consumed record's correlation ID into the MDC while its listener runs, so the listener's
 * log lines and the records it sends carry the ID of the request that started the chain. Records
 * without one (older producers, replays) are handled without an ID rather than given a made-up one.
 */
public class CorrelationIdRecordInterceptor implements RecordInterceptor<Object, Object> {
    @Override
    public ConsumerRecord<Object, Object> intercept(ConsumerRecord<Object, Object> record, Consumer<Object, Object> consumer) {
        CorrelationId.from(record.headers()).ifPresentOrElse(
                id -> MDC.put(CorrelationId.MDC_KEY, id),
                () -> MDC.remove(CorrelationId.MDC_KEY));
        return record;
    }

    @Override
    public void afterRecord(ConsumerRecord<Object, Object> record, Consumer<Object, Object> consumer) {
        MDC.remove(CorrelationId.MDC_KEY);
    }

    @Override
    public void clearThreadState(Consumer<?, ?> consumer) {
        MDC.remove(CorrelationId.MDC_KEY);
    }
}
