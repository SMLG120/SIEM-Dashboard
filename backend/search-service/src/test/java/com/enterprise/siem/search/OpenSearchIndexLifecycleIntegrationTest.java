package com.enterprise.siem.search;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/** ADR-017 against a real OpenSearch (the version Compose runs): bulk, monthly indices, template, retention. */
@Testcontainers
class OpenSearchIndexLifecycleIntegrationTest {
    @Container
    static final GenericContainer<?> OPENSEARCH = new GenericContainer<>("opensearchproject/opensearch:2.15.0")
            .withEnv("discovery.type", "single-node")
            .withEnv("DISABLE_SECURITY_PLUGIN", "true")
            .withEnv("DISABLE_INSTALL_DEMO_CONFIG", "true")
            .withEnv("OPENSEARCH_JAVA_OPTS", "-Xms256m -Xmx256m")
            .withExposedPorts(9200)
            .waitingFor(Wait.forHttp("/_cluster/health").forPort(9200).withStartupTimeout(Duration.ofMinutes(3)));

    static final ObjectMapper JSON = JsonMapper.builder().build();
    static final HttpClient HTTP = HttpClient.newHttpClient();
    static OpenSearchSearchIndex index;

    @BeforeAll
    static void start() throws Exception {
        // A pre-V3 single index with a document in it: reads must keep finding it.
        http("PUT", "/siem-events/_doc/legacy-1?refresh=true",
                "{\"timestamp\":\"2026-01-15T10:00:00Z\",\"eventType\":\"LOGIN_FAILURE\",\"severity\":\"HIGH\",\"message\":\"legacy doc\"}");
        index = new OpenSearchSearchIndex(OPENSEARCH.getHost(), OPENSEARCH.getMappedPort(9200), 90, JSON);
        index.bootstrapAtStartup();
    }

    static Map<String, Object> http(String method, String path, String body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(
                "http://" + OPENSEARCH.getHost() + ":" + OPENSEARCH.getMappedPort(9200) + path));
        request.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        request.header("Content-Type", "application/json");
        String response = HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString()).body();
        return response.isBlank() ? Map.of() : JSON.readValue(response, new TypeReference<>() {
        });
    }

    @Test
    @SuppressWarnings("unchecked")
    void bulkWritesGoToMonthlyIndicesThatGetTheTemplateAndThePolicy() throws Exception {
        List<SearchIndex.Document> docs = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            String month = i % 2 == 0 ? "2026-11" : "2026-12";
            docs.add(new SearchIndex.Document("bulk-" + i, Map.of(
                    "timestamp", month + "-0" + (1 + i % 9) + "T12:00:00Z",
                    "eventType", "DNS_QUERY", "severity", "INFO", "message", "bulk doc " + i)));
        }
        assertThat(index.indexAll(SearchCapture.EVENTS_INDEX, docs)).isEmpty();
        assertThat(index.indexAll(SearchCapture.EVENTS_INDEX, docs)).as("redelivery overwrites, no duplicates").isEmpty();
        http("POST", "/siem-events*/_refresh", null);

        assertThat(http("GET", "/siem-events-2026.11/_count", null).get("count")).isEqualTo(150);
        assertThat(http("GET", "/siem-events-2026.12/_count", null).get("count")).isEqualTo(150);
        assertThat(index.count(SearchCapture.EVENTS_INDEX)).as("monthly + legacy").isEqualTo(301);
        assertThat(index.search(SearchCapture.EVENTS_INDEX, "legacy", 10)).extracting(SearchIndex.SearchHit::id).containsExactly("legacy-1");
        assertThat(index.severityCounts(SearchCapture.EVENTS_INDEX)).containsEntry("INFO", 300L).containsEntry("HIGH", 1L);

        Map<String, Object> settings = (Map<String, Object>) ((Map<String, Object>) ((Map<String, Object>)
                http("GET", "/siem-events-2026.12/_settings", null).get("siem-events-2026.12")).get("settings")).get("index");
        assertThat(settings).containsEntry("refresh_interval", "5s").containsEntry("number_of_replicas", "0")
                .containsEntry("number_of_shards", "1");
        Map<String, Object> mappings = (Map<String, Object>) ((Map<String, Object>) ((Map<String, Object>)
                http("GET", "/siem-events-2026.12/_mapping", null).get("siem-events-2026.12")).get("mappings"));
        assertThat(mappings.get("dynamic")).isEqualTo("false");

        // ISM attaches asynchronously after index creation.
        Object policy = null;
        for (int i = 0; i < 40 && policy == null; i++) {
            Map<String, Object> explain = (Map<String, Object>) http("GET", "/_plugins/_ism/explain/siem-events-2026.12", null)
                    .get("siem-events-2026.12");
            policy = explain == null ? null : explain.get("index.plugins.index_state_management.policy_id");
            if (policy == null) {
                Thread.sleep(250);
            }
        }
        assertThat(policy).isEqualTo(OpenSearchSearchIndex.RETENTION_POLICY);
        assertThat(String.valueOf(http("GET", "/_plugins/_ism/policies/" + OpenSearchSearchIndex.RETENTION_POLICY, null)))
                .contains("min_index_age=121d");
    }

    @Test
    void aBadDocumentIsReportedAtItsPositionAsNonRetryable() {
        List<SearchIndex.Document> docs = List.of(
                new SearchIndex.Document("ok-1", Map.of("timestamp", "2026-12-01T00:00:00Z", "message", "fine")),
                new SearchIndex.Document("bad-1", Map.of("timestamp", "2026-12-01T00:00:00Z", "destinationPort", "not-a-number")),
                new SearchIndex.Document("ok-2", Map.of("timestamp", "2026-12-01T00:00:00Z", "message", "fine")));
        Optional<SearchIndex.Failure> failure = index.indexAll(SearchCapture.ALERTS_INDEX, docs); // own index: no effect on event counts
        assertThat(failure).hasValueSatisfying(f -> {
            assertThat(f.position()).isEqualTo(1);
            assertThat(f.cause()).isInstanceOf(com.enterprise.siem.common.kafka.NonRetryableRecordException.class)
                    .hasMessageContaining("400");
        });
    }

    @Test
    void bootstrapIsIdempotentAndUpdatesAChangedRetention() throws Exception {
        OpenSearchSearchIndex longer = new OpenSearchSearchIndex(OPENSEARCH.getHost(), OPENSEARCH.getMappedPort(9200), 365, JSON);
        longer.ensureBootstrapped();
        assertThat(String.valueOf(http("GET", "/_plugins/_ism/policies/" + OpenSearchSearchIndex.RETENTION_POLICY, null)))
                .contains("min_index_age=396d");
        index.bootstrapAtStartup(); // already bootstrapped: no-op
        new OpenSearchSearchIndex(OPENSEARCH.getHost(), OPENSEARCH.getMappedPort(9200), 90, JSON).ensureBootstrapped();
        assertThat(String.valueOf(http("GET", "/_plugins/_ism/policies/" + OpenSearchSearchIndex.RETENTION_POLICY, null)))
                .contains("min_index_age=121d");
    }
}
