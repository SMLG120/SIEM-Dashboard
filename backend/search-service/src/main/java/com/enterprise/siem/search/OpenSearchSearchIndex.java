package com.enterprise.siem.search;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import org.apache.http.HttpHost;
import org.opensearch.client.Response;
import org.opensearch.client.RestClient;
import org.opensearch.client.RestClientBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import com.enterprise.siem.common.kafka.NonRetryableRecordException;

import java.io.IOException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Component
@ConditionalOnProperty(name = "siem.search.storage", havingValue = "opensearch")
class OpenSearchSearchIndex implements SearchIndex {
    private static final Logger log = LoggerFactory.getLogger(OpenSearchSearchIndex.class);

    static final String RETENTION_POLICY = "siem-retention";
    private static final DateTimeFormatter MONTH = DateTimeFormatter.ofPattern("yyyy.MM").withZone(ZoneOffset.UTC);
    /** A monthly index holds up to 31 days, so it is kept this much longer than the retention period. */
    private static final int LONGEST_MONTH_DAYS = 31;

    private final RestClient client;
    private final ObjectMapper objectMapper;
    private final int retentionDays;
    private volatile boolean bootstrapped;

    OpenSearchSearchIndex(
            @Value("${siem.search.opensearch.host}") String host,
            @Value("${siem.search.opensearch.port}") int port,
            @Value("${siem.search.retention-days:90}") int retentionDays,
            ObjectMapper objectMapper
    ) {
        this.objectMapper = objectMapper;
        this.retentionDays = retentionDays;
        RestClientBuilder builder = RestClient.builder(new HttpHost(host, port, "http"));
        builder.setRequestConfigCallback(config -> config.setConnectTimeout(2000).setSocketTimeout(5000));
        this.client = builder.build();
    }

    /**
     * Explicit mapping, applied by the index template when a monthly index is created. It mirrors what dynamic mapping
     * produced in v1 (text + keyword sub-field, date timestamp) so existing indexes and queries
     * keep working, but turns dynamic mapping off so arbitrary fields can't bloat the mapping.
     */
    static Map<String, Object> mapping() {
        Map<String, Object> textWithKeyword = Map.of("type", "text",
                "fields", Map.of("keyword", Map.of("type", "keyword", "ignore_above", 256)));
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("timestamp", Map.of("type", "date"));
        for (String field : List.of("eventType", "severity", "category", "sourceIp", "sourceHost", "destinationIp",
                "userName", "message", "ruleId", "ruleName", "description", "eventId", "status")) {
            properties.put(field, textWithKeyword);
        }
        properties.put("destinationPort", Map.of("type", "long"));
        return Map.of("mappings", Map.of("dynamic", false, "properties", properties));
    }

    /**
     * Monthly physical index for a document (ADR-017), from its own timestamp, so a redelivered
     * document always lands in the same index and its ID stays unique. No timestamp: the current month.
     */
    static String physicalIndex(String logicalName, Object timestamp) {
        Instant at = Instant.now();
        if (timestamp != null) {
            try {
                at = Instant.parse(String.valueOf(timestamp));
            } catch (DateTimeParseException ignored) {
                // keep "now": the mapping rejects the bad value and the record is dead-lettered
            }
        }
        return logicalName + "-" + MONTH.format(at);
    }

    /** Reads cover the monthly indices and the single pre-V3 index ({@code siem-events}) alike. */
    static String readPattern(String logicalName) {
        return logicalName + "*";
    }

    /**
     * One index template per logical index: explicit mapping, 1 shard, no replicas (single node), and a
     * 5 s refresh instead of 1 s (less merging and heap; the dashboard refreshes every 10 s anyway).
     */
    static Map<String, Object> indexTemplate(String logicalName) {
        return Map.of(
                "index_patterns", List.of(logicalName + "-*"),
                "priority", 100,
                "template", Map.of(
                        "settings", Map.of("number_of_shards", 1, "number_of_replicas", 0, "refresh_interval", "5s"),
                        "mappings", mapping().get("mappings")));
    }

    /**
     * Deletes a monthly index once it is {@code retention + 31} days old. Its newest document is then
     * at least {@code retention} days old, so every document stays searchable for the full period.
     * PostgreSQL keeps its own copy of events and alerts; this only bounds the search index.
     */
    static Map<String, Object> retentionPolicy(int retentionDays) {
        return Map.of("policy", Map.of(
                "description", "SIEM search retention: " + retentionDays + " days (ADR-017)",
                "default_state", "hot",
                "states", List.of(
                        Map.of("name", "hot", "actions", List.of(), "transitions", List.of(Map.of(
                                "state_name", "delete",
                                "conditions", Map.of("min_index_age", (retentionDays + LONGEST_MONTH_DAYS) + "d")))),
                        Map.of("name", "delete", "actions", List.of(Map.of("delete", Map.of())), "transitions", List.of())),
                "ism_template", List.of(Map.of(
                        "index_patterns", List.of(SearchCapture.EVENTS_INDEX + "-*", SearchCapture.ALERTS_INDEX + "-*"),
                        "priority", 100))));
    }

    @org.springframework.context.event.EventListener(org.springframework.boot.context.event.ApplicationReadyEvent.class)
    void bootstrapAtStartup() {
        try {
            ensureBootstrapped();
        } catch (SearchUnavailableException e) {
            // Not fatal: the first write tries again, and fails (so Kafka retries) until it works.
            log.warn("OpenSearch templates/retention not set up yet: {}", e.getMessage());
        }
    }

    /**
     * Templates and the retention policy must exist before the first monthly index is created: a template
     * only applies at creation, and the policy's {@code ism_template} only attaches to indices created after it.
     */
    void ensureBootstrapped() {
        if (bootstrapped) {
            return;
        }
        synchronized (this) {
            if (bootstrapped) {
                return;
            }
            try {
                for (String logical : List.of(SearchCapture.EVENTS_INDEX, SearchCapture.ALERTS_INDEX)) {
                    org.opensearch.client.Request template =
                            new org.opensearch.client.Request("PUT", "/_index_template/" + logical);
                    template.setJsonEntity(objectMapper.writeValueAsString(indexTemplate(logical)));
                    client.performRequest(template);
                }
                putRetentionPolicy();
                bootstrapped = true;
                log.info("OpenSearch index templates and {}-day retention policy in place", retentionDays);
            } catch (IOException e) {
                throw new SearchUnavailableException("OpenSearch bootstrap failed: " + e.getMessage(), e);
            }
        }
    }

    /** Creates the policy, or updates it (optimistic concurrency) so a changed retention takes effect for new indices. */
    private void putRetentionPolicy() throws IOException {
        String path = "/_plugins/_ism/policies/" + RETENTION_POLICY;
        String query = "";
        try {
            Response existing = client.performRequest(new org.opensearch.client.Request("GET", path));
            Map<String, Object> parsed = objectMapper.readValue(existing.getEntity().getContent(), new TypeReference<>() {
            });
            query = "?if_seq_no=" + parsed.get("_seq_no") + "&if_primary_term=" + parsed.get("_primary_term");
        } catch (org.opensearch.client.ResponseException e) {
            if (e.getResponse().getStatusLine().getStatusCode() != 404) {
                throw e;
            }
        }
        org.opensearch.client.Request put = new org.opensearch.client.Request("PUT", path + query);
        put.setJsonEntity(objectMapper.writeValueAsString(retentionPolicy(retentionDays)));
        client.performRequest(put);
    }

    @Override
    public void index(String indexName, String id, Map<String, Object> document) {
        indexAll(indexName, List.of(new Document(id, document))).ifPresent(failure -> {
            throw failure.cause();
        });
    }

    /**
     * One {@code _bulk} request for the whole batch. Indexing by ID is idempotent, so a redelivered
     * document overwrites itself. Per-document errors: 429 and 5xx are transient (retried); any other
     * status means the document itself is bad (e.g. an unparsable date) and is not retried.
     */
    @Override
    public Optional<Failure> indexAll(String indexName, List<Document> documents) {
        if (documents.isEmpty()) {
            return Optional.empty();
        }
        ensureBootstrapped();
        StringBuilder body = new StringBuilder(documents.size() * 512);
        for (Document document : documents) {
            body.append(objectMapper.writeValueAsString(Map.of("index", Map.of(
                            "_index", physicalIndex(indexName, document.fields().get("timestamp")),
                            "_id", document.id()))))
                    .append('\n')
                    .append(objectMapper.writeValueAsString(document.fields()))
                    .append('\n');
        }
        Map<String, Object> parsed;
        try {
            org.opensearch.client.Request request = new org.opensearch.client.Request("POST", "/_bulk");
            request.setEntity(new org.apache.http.nio.entity.NStringEntity(body.toString(),
                    org.apache.http.entity.ContentType.create("application/x-ndjson", java.nio.charset.StandardCharsets.UTF_8)));
            Response response = client.performRequest(request);
            parsed = objectMapper.readValue(response.getEntity().getContent(), new TypeReference<>() {
            });
        } catch (IOException e) {
            throw new SearchUnavailableException("Bulk indexing " + documents.size() + " documents into "
                    + indexName + " failed: " + e.getMessage(), e);
        }
        if (!Boolean.TRUE.equals(parsed.get("errors"))) {
            return Optional.empty();
        }
        List<Object> items = castList(parsed.get("items"));
        for (int i = 0; i < items.size(); i++) {
            Map<String, Object> item = castMap(castMap(items.get(i)) == null ? null : castMap(items.get(i)).get("index"));
            if (item == null || item.get("error") == null) {
                continue;
            }
            int status = item.get("status") instanceof Number n ? n.intValue() : 500;
            String message = "Indexing " + indexName + "/" + item.get("_id") + " failed (" + status + "): " + item.get("error");
            RuntimeException cause = status == 429 || status >= 500
                    ? new SearchUnavailableException(message, null)
                    : new NonRetryableRecordException(message);
            return Optional.of(new Failure(i, cause));
        }
        return Optional.empty();
    }

    @Override
    public List<SearchHit> recent(String indexName, int limit) {
        Map<String, Object> body = Map.of(
                "size", limit,
                "query", Map.of("match_all", Map.of()),
                "sort", List.of(Map.of("timestamp", Map.of("order", "desc", "unmapped_type", "date")))
        );
        return runSearch(indexName, body);
    }

    @Override
    public List<SearchHit> search(String indexName, String query, int limit) {
        return runSearch(indexName, searchBody(query, limit));
    }

    /**
     * simple_query_string never throws on user syntax (unlike query_string) and supports quoted
     * phrases, -exclusion and trailing* prefixes; terms are ANDed so extra words narrow results.
     */
    static Map<String, Object> searchBody(String query, int limit) {
        return Map.of(
                "size", limit,
                "query", Map.of("simple_query_string", Map.of(
                        "query", query,
                        "fields", List.of("message", "eventType", "severity", "sourceIp", "sourceHost", "destinationIp",
                                "userName", "ruleId", "ruleName", "description", "status", "category"),
                        "default_operator", "and",
                        "flags", "AND|OR|NOT|PHRASE|PREFIX|WHITESPACE|ESCAPE",
                        "lenient", true
                )),
                "sort", List.of(Map.of("timestamp", Map.of("order", "desc", "unmapped_type", "date")))
        );
    }

    private List<SearchHit> runSearch(String indexName, Map<String, Object> body) {
        try {
            org.opensearch.client.Request request =
                    new org.opensearch.client.Request("POST", "/" + readPattern(indexName) + "/_search");
            request.setJsonEntity(objectMapper.writeValueAsString(body));
            Response response = client.performRequest(request);
            Map<String, Object> parsed = objectMapper.readValue(
                    response.getEntity().getContent(), new TypeReference<>() {
                    });
            return parseHits(indexName, parsed);
        } catch (org.opensearch.client.ResponseException e) {
            if (e.getResponse().getStatusLine().getStatusCode() == 404) {
                return List.of(); // index not created yet: nothing indexed
            }
            throw new SearchUnavailableException("Search failed on " + indexName, e);
        } catch (IOException e) {
            throw new SearchUnavailableException("Search failed on " + indexName, e);
        }
    }

    private List<SearchHit> parseHits(String indexName, Map<String, Object> parsed) {
        List<SearchHit> hits = new ArrayList<>();
        Map<String, Object> root = castMap(parsed.get("hits"));
        if (root == null) {
            return hits;
        }
        for (Object rawHit : castList(root.get("hits"))) {
            Map<String, Object> hit = castMap(rawHit);
            if (hit == null) {
                continue;
            }
            String id = String.valueOf(hit.get("_id"));
            Map<String, Object> source = castMap(hit.get("_source"));
            if (source == null) {
                continue;
            }
            String timestampText = source.get("timestamp") == null ? null : String.valueOf(source.get("timestamp"));
            Instant timestamp = timestampText == null ? null : Instant.parse(timestampText);
            Map<String, Object> fields = new LinkedHashMap<>(source);
            fields.remove("timestamp");
            hits.add(new SearchHit(indexName, id, timestamp, fields));
        }
        return hits;
    }

    @Override
    public long count(String indexName) {
        try {
            org.opensearch.client.Request request =
                    new org.opensearch.client.Request("GET", "/" + readPattern(indexName) + "/_count");
            Response response = client.performRequest(request);
            Map<String, Object> parsed = objectMapper.readValue(
                    response.getEntity().getContent(), new TypeReference<>() {
                    });
            return ((Number) parsed.get("count")).longValue();
        } catch (org.opensearch.client.ResponseException e) {
            if (e.getResponse().getStatusLine().getStatusCode() == 404) {
                return 0;
            }
            throw new SearchUnavailableException("Count failed on " + indexName, e);
        } catch (IOException e) {
            throw new SearchUnavailableException("Count failed on " + indexName, e);
        }
    }

    @Override
    public Map<String, Long> severityCounts(String indexName) {
        Map<String, Object> body = Map.of(
                "size", 0,
                "aggs", Map.of("severity", Map.of(
                        "terms", Map.of("field", "severity.keyword", "size", 10)
                ))
        );
        Map<String, Long> counts = new LinkedHashMap<>();
        try {
            org.opensearch.client.Request request =
                    new org.opensearch.client.Request("POST", "/" + readPattern(indexName) + "/_search");
            request.setJsonEntity(objectMapper.writeValueAsString(body));
            Response response = client.performRequest(request);
            Map<String, Object> parsed = objectMapper.readValue(
                    response.getEntity().getContent(), new TypeReference<>() {
                    });
            Map<String, Object> root = castMap(parsed.get("aggregations"));
            if (root != null) {
                Map<String, Object> severityAgg = castMap(root.get("severity"));
                if (severityAgg != null) {
                    for (Object bucket : castList(severityAgg.get("buckets"))) {
                        Map<String, Object> bucketMap = castMap(bucket);
                        if (bucketMap != null) {
                            counts.put(String.valueOf(bucketMap.get("key")),
                                    ((Number) bucketMap.get("doc_count")).longValue());
                        }
                    }
                }
            }
        } catch (org.opensearch.client.ResponseException e) {
            if (e.getResponse().getStatusLine().getStatusCode() != 404) {
                throw new SearchUnavailableException("Aggregation failed on " + indexName, e);
            }
        } catch (IOException e) {
            throw new SearchUnavailableException("Aggregation failed on " + indexName, e);
        }
        return counts;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Object value) {
        return value instanceof Map<?, ?> ? (Map<String, Object>) value : null;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> castList(Object value) {
        return value instanceof List<?> ? (List<Object>) value : List.of();
    }
}