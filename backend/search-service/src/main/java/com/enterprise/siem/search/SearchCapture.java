package com.enterprise.siem.search;

import com.enterprise.siem.common.model.SecurityEvent;
import com.enterprise.siem.common.model.SiemAlert;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.springframework.core.log.LogAccessor;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.listener.BatchListenerFailedException;
import org.springframework.kafka.support.serializer.DeserializationException;
import org.springframework.kafka.support.serializer.SerializationUtils;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

@Component
public class SearchCapture {
    public static final String EVENTS_INDEX = "siem-events";
    public static final String ALERTS_INDEX = "siem-alerts";

    private static final LogAccessor LOG = new LogAccessor(SearchCapture.class);

    private final SearchIndex index;

    public SearchCapture(SearchIndex index) {
        this.index = index;
    }

    /**
     * Batch listeners (ADR-017): one poll (up to 500 records) becomes one {@code _bulk} request instead of
     * one HTTP request per record. Measured before: 440-485 events/s, the slowest consumer in the pipeline.
     */
    @KafkaListener(topics = "siem.events", groupId = "search-service-events", batch = "true")
    public void onEvents(List<ConsumerRecord<String, SecurityEvent>> records) {
        indexBatch(EVENTS_INDEX, records, event -> new SearchIndex.Document(event.id(), eventAsDocument(event)));
    }

    @KafkaListener(topics = "siem.alerts", groupId = "search-service-alerts", batch = "true")
    public void onAlerts(List<ConsumerRecord<String, SiemAlert>> records) {
        indexBatch(ALERTS_INDEX, records, alert -> new SearchIndex.Document(alert.id(), alertAsDocument(alert)));
    }

    /**
     * Error handling keeps the per-record guarantees of the old listeners. A failure is reported as a
     * {@link BatchListenerFailedException} naming the failed record, so the shared error handler commits
     * everything before it, retries that record with back-off and finally dead-letters it alone; the
     * records after it are redelivered. Hence the order below: index the good prefix <i>first</i>, then
     * report the record that could not be read.
     */
    <T> void indexBatch(String indexName, List<ConsumerRecord<String, T>> records,
                        Function<T, SearchIndex.Document> toDocument) {
        List<SearchIndex.Document> documents = new ArrayList<>(records.size());
        int unreadable = -1;
        for (int i = 0; i < records.size(); i++) {
            T value = records.get(i).value();
            if (value == null) { // the ErrorHandlingDeserializer could not read it
                unreadable = i;
                break;
            }
            documents.add(toDocument.apply(value));
        }
        if (!documents.isEmpty()) {
            Optional<SearchIndex.Failure> failure;
            try {
                failure = index.indexAll(indexName, documents);
            } catch (RuntimeException e) { // the whole request failed: retry from the first record
                throw new BatchListenerFailedException("Bulk indexing into " + indexName + " failed: " + e.getMessage(),
                        e, records.getFirst());
            }
            if (failure.isPresent()) {
                ConsumerRecord<String, T> failed = records.get(failure.get().position());
                // The cause's message goes in too: it becomes the DLT record's kafka_dlt-exception-message.
                throw new BatchListenerFailedException("Indexing " + indexName + "/" + failed.key() + " failed: "
                        + failure.get().cause().getMessage(), failure.get().cause(), failed);
            }
        }
        if (unreadable >= 0) {
            ConsumerRecord<String, T> record = records.get(unreadable);
            DeserializationException cause = SerializationUtils.getExceptionFromHeader(record,
                    SerializationUtils.VALUE_DESERIALIZER_EXCEPTION_HEADER, LOG);
            throw new BatchListenerFailedException("Unreadable record on " + record.topic(),
                    cause != null ? cause : new IllegalArgumentException("record has no value"), record);
        }
    }

    private Map<String, Object> eventAsDocument(SecurityEvent event) {
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("timestamp", event.timestamp() == null ? null : event.timestamp().toString());
        doc.put("eventType", event.eventType());
        doc.put("severity", event.severity() == null ? null : event.severity().name());
        doc.put("category", event.category());
        doc.put("sourceIp", event.sourceIp());
        doc.put("sourceHost", event.sourceHost());
        doc.put("destinationIp", event.destinationIp());
        doc.put("destinationPort", event.destinationPort());
        doc.put("userName", event.userName());
        doc.put("message", event.message());
        return doc;
    }

    private Map<String, Object> alertAsDocument(SiemAlert alert) {
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("timestamp", alert.createdAt() == null ? null : alert.createdAt().toString());
        doc.put("ruleId", alert.ruleId());
        doc.put("ruleName", alert.ruleName());
        doc.put("description", alert.description());
        doc.put("severity", alert.severity() == null ? null : alert.severity().name());
        doc.put("eventType", alert.eventType());
        doc.put("eventId", alert.eventId());
        doc.put("sourceIp", alert.sourceIp());
        doc.put("userName", alert.userName());
        doc.put("status", alert.status() == null ? null : alert.status().name());
        return doc;
    }
}