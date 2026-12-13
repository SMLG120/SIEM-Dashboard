package com.enterprise.siem.search;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * {@code indexName} is the logical name ({@code siem-events}, {@code siem-alerts}). How it maps to
 * physical indices is the implementation's business: OpenSearch writes monthly indices (ADR-017).
 */
public interface SearchIndex {
    void index(String indexName, String id, Map<String, Object> document);

    /**
     * Indexes a batch, in order, and reports the first document that failed (empty if all succeeded).
     * Documents after a failed one may or may not have been indexed: callers redeliver them, and
     * indexing by ID is idempotent. Throws if the batch as a whole could not be sent.
     */
    default Optional<Failure> indexAll(String indexName, List<Document> documents) {
        for (int i = 0; i < documents.size(); i++) {
            try {
                index(indexName, documents.get(i).id(), documents.get(i).fields());
            } catch (RuntimeException e) {
                return Optional.of(new Failure(i, e));
            }
        }
        return Optional.empty();
    }

    List<SearchHit> recent(String indexName, int limit);

    List<SearchHit> search(String indexName, String query, int limit);

    long count(String indexName);

    Map<String, Long> severityCounts(String indexName);

    record Document(String id, Map<String, Object> fields) {
    }

    /** {@code position} is the document's index in the batch passed to {@link #indexAll}. */
    record Failure(int position, RuntimeException cause) {
    }

    record SearchHit(String indexName, String id, Instant timestamp, Map<String, Object> fields) {
    }
}
