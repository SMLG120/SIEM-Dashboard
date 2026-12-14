package com.enterprise.siem.audit;

import com.enterprise.siem.common.kafka.NonRetryableRecordException;
import com.enterprise.siem.common.kafka.SchemaVersions;
import com.enterprise.siem.common.outbox.TransactionalOutbox;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.common.header.Header;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/**
 * Normalises change records from the services into the audit log:
 * <ul>
 *   <li>{@code siem.rules}: rule enable/disable/severity changes (detection service)</li>
 *   <li>{@code siem.audit}: alert workflow history (alert service)</li>
 *   <li>{@code siem.incidents}: incident timeline entries (incident service)</li>
 * </ul>
 * Records are mapped field by field from raw JSON, so producers can evolve without class coupling.
 */
@Component
public class AuditConsumer {
    private final AuditRepository repository;
    private final ObjectMapper json;

    public AuditConsumer(AuditRepository repository, ObjectMapper json) {
        this.repository = repository;
        this.json = json;
    }

    @KafkaListener(topics = {"siem.rules", "siem.audit", "siem.incidents"}, groupId = "audit-service")
    public void onRecord(ConsumerRecord<String, String> record) {
        JsonNode node;
        try {
            node = json.readTree(record.value());
        } catch (JacksonException | IllegalArgumentException e) {
            throw new NonRetryableRecordException("unparseable audit record");
        }
        if (node == null || !node.isObject()) {
            throw new NonRetryableRecordException("audit record is not a JSON object");
        }
        checkSchemaVersion(record.topic(), node);
        switch (record.topic()) {
            case "siem.rules" -> repository.append(
                    instant(node.get("changedAt")), text(node, "actor", "unknown"),
                    prefixed("RULE_", text(node, "action", "CHANGED")), "RULE", text(node, "ruleId", "?"),
                    node.hasNonNull("severity") ? "severity=" + node.get("severity").asString()
                            + (node.hasNonNull("resultingVersion") ? " version=" + node.get("resultingVersion").asString() : "")
                            : node.hasNonNull("resultingVersion") ? "version=" + node.get("resultingVersion").asString() : null,
                    record.topic(), record.partition(), record.offset(), messageId(record));
            // alert-service also audits AI assistant questions here, marked by the optional entityType
            // (absent on every earlier message, which keeps meaning ALERT).
            case "siem.audit" -> {
                String entity = text(node, "entityType", "ALERT");
                boolean alert = entity.equals("ALERT");
                repository.append(
                        instant(node.get("occurredAt")), text(node, "actor", "unknown"),
                        alert ? prefixed("ALERT_", text(node, "action", "CHANGED")) : text(node, "action", "CHANGED"),
                        alert ? "ALERT" : entity, alert ? text(node, "alertId", "?") : text(node, "entityId", "?"),
                        detail(node), record.topic(), record.partition(), record.offset(), messageId(record));
            }
            case "siem.incidents" -> repository.append(
                    instant(node.get("at")), text(node, "actor", "system"),
                    prefixed("INCIDENT_", text(node, "action", "CHANGED")), "INCIDENT", text(node, "incidentId", "?"),
                    node.hasNonNull("detail") ? node.get("detail").asString() : text(node, "title", null),
                    record.topic(), record.partition(), record.offset(), messageId(record));
            default -> throw new NonRetryableRecordException("unexpected topic " + record.topic());
        }
    }

    /**
     * Newest envelope version this build understands, per topic (ADR-010). audit-service reads raw JSON
     * from three producers, so it can't use their record classes; keep in step with
     * {@code RuleChange}, {@code AlertHistoryEntry} and {@code IncidentEvent}.
     */
    static final Map<String, Integer> LATEST_SCHEMA_VERSIONS = Map.of("siem.rules", 1, "siem.audit", 1, "siem.incidents", 2);

    private static void checkSchemaVersion(String topic, JsonNode node) {
        Integer latest = LATEST_SCHEMA_VERSIONS.get(topic);
        if (latest == null) {
            return; // unexpected topic; rejected below
        }
        JsonNode version = node.get("schemaVersion");
        int value = version == null || version.isNull() ? 1 : version.isIntegralNumber() ? version.asInt() : 0;
        SchemaVersions.check(topic, "envelope", value, latest).ifPresent(problem -> {
            throw new NonRetryableRecordException(problem);
        });
    }

    /** The outbox message ID header (ADR-008), or null if absent or malformed. */
    static UUID messageId(ConsumerRecord<String, String> record) {
        Header header = record.headers().lastHeader(TransactionalOutbox.MESSAGE_ID_HEADER);
        if (header == null || header.value() == null) {
            return null;
        }
        try {
            return UUID.fromString(new String(header.value(), StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Incident actions already read e.g. INCIDENT_CREATED; avoid INCIDENT_INCIDENT_CREATED. */
    static String prefixed(String prefix, String action) {
        return action.startsWith(prefix) ? action : prefix + action;
    }

    private static String detail(JsonNode node) {
        StringBuilder sb = new StringBuilder();
        if (node.hasNonNull("fromStatus") || node.hasNonNull("toStatus")) {
            sb.append(text(node, "fromStatus", "-")).append(" -> ").append(text(node, "toStatus", "-"));
        }
        if (node.hasNonNull("detail")) {
            if (!sb.isEmpty()) {
                sb.append("; ");
            }
            sb.append(node.get("detail").asString());
        }
        return sb.isEmpty() ? null : sb.toString();
    }

    private static String text(JsonNode node, String field, String fallback) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() || value.asString().isBlank() ? fallback : value.asString();
    }

    /** Accepts ISO-8601 strings and the epoch-seconds decimals older Jackson 2 producers wrote. */
    static Instant instant(JsonNode value) {
        if (value == null || value.isNull()) {
            return Instant.now();
        }
        if (value.isNumber()) {
            BigDecimal seconds = value.decimalValue();
            return Instant.ofEpochSecond(seconds.longValue(),
                    seconds.remainder(BigDecimal.ONE).movePointRight(9).intValue());
        }
        try {
            return Instant.parse(value.asString());
        } catch (RuntimeException e) {
            return Instant.now();
        }
    }
}
