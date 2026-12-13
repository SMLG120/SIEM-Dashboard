package com.enterprise.siem.search;

import com.enterprise.siem.common.kafka.NonRetryableRecordException;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.junit.jupiter.api.Test;
import org.springframework.kafka.listener.BatchListenerFailedException;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * ADR-017 batch listener: whatever fails, the records before it are indexed and the exception names
 * exactly the failed record, so the error handler commits the prefix and retries/dead-letters only it.
 */
class SearchCaptureBatchTest {
    private final List<List<String>> bulkCalls = new ArrayList<>();
    private Optional<SearchIndex.Failure> nextResult = Optional.empty();
    private RuntimeException nextThrow;

    private final SearchIndex index = new InMemorySearchIndex() {
        @Override
        public Optional<Failure> indexAll(String indexName, List<Document> documents) {
            bulkCalls.add(documents.stream().map(Document::id).toList());
            if (nextThrow != null) {
                throw nextThrow;
            }
            return nextResult;
        }
    };
    private final SearchCapture capture = new SearchCapture(index);

    private static List<ConsumerRecord<String, String>> records(String... values) {
        List<ConsumerRecord<String, String>> records = new ArrayList<>();
        for (int i = 0; i < values.length; i++) {
            records.add(new ConsumerRecord<>("siem.events", 0, i, "k" + i, values[i]));
        }
        return records;
    }

    private void run(List<ConsumerRecord<String, String>> records) {
        capture.indexBatch("siem-events", records, v -> new SearchIndex.Document(v, Map.of()));
    }

    @Test
    void aHealthyBatchIsOneBulkCall() {
        run(records("a", "b", "c"));
        assertThat(bulkCalls).containsExactly(List.of("a", "b", "c"));
    }

    @Test
    void anUnreadableRecordIsReportedAfterThePrefixIsIndexed() {
        List<ConsumerRecord<String, String>> records = records("a", "b", null, "d");
        assertThatThrownBy(() -> run(records))
                .isInstanceOfSatisfying(BatchListenerFailedException.class, e -> assertThat(e.getRecord()).isSameAs(records.get(2)));
        assertThat(bulkCalls).containsExactly(List.of("a", "b"));
    }

    @Test
    void aFailedDocumentNamesItsOwnRecordAndKeepsItsCause() {
        nextResult = Optional.of(new SearchIndex.Failure(1, new NonRetryableRecordException("mapper_parsing_exception")));
        List<ConsumerRecord<String, String>> records = records("a", "b", "c");
        assertThatThrownBy(() -> run(records))
                .isInstanceOfSatisfying(BatchListenerFailedException.class, e -> assertThat(e.getRecord()).isSameAs(records.get(1)))
                .hasRootCauseInstanceOf(NonRetryableRecordException.class);
    }

    @Test
    void aFailedRequestIsRetriedFromTheFirstRecord() {
        nextThrow = new SearchUnavailableException("connection refused", null);
        List<ConsumerRecord<String, String>> records = records("a", "b");
        assertThatThrownBy(() -> run(records))
                .isInstanceOfSatisfying(BatchListenerFailedException.class, e -> assertThat(e.getRecord()).isSameAs(records.get(0)))
                .hasCauseInstanceOf(SearchUnavailableException.class);
    }
}
