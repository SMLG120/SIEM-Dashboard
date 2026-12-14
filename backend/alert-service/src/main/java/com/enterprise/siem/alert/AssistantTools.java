package com.enterprise.siem.alert;

import com.anthropic.core.JsonValue;
import com.anthropic.models.beta.messages.BetaTool;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The read-only tools the AI assistant can call (Phase 5). Each one is a fixed, parameterised query
 * with hard limits on time range and rows, so the model can't run arbitrary SQL or pull the whole
 * table. Every alert and event ID a tool returns is recorded in the conversation's {@link Evidence};
 * the answer may only cite those IDs.
 *
 * <p>alert-service owns {@code siem_alert}; {@code siem_event} belongs to ingestion-service and is
 * only read here (a decision taken for the assistant, so it needs no service-to-service calls).
 *
 * <p>Event messages and alert notes come from outside the SOC (log sources, attackers) or from users.
 * They are returned as data and marked as such in the system prompt; the tools can't change anything,
 * so text in them can at worst mislead the answer, which the citations let an analyst check.
 */
@Component
public class AssistantTools {
    static final int MAX_HOURS = 720;
    static final int MAX_ALERTS = 50;
    static final int MAX_EVENTS = 100;
    static final int MAX_TEXT = 300;
    private static final String SEVERITY_RANK =
            "CASE severity WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END";

    private final JdbcClient jdbc;
    private final ObjectMapper json;

    public AssistantTools(JdbcClient jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    /** IDs the tools have returned in one conversation, plus how many records left the deployment. */
    public static final class Evidence {
        final Set<String> alertIds = new java.util.HashSet<>();
        final Set<String> eventIds = new java.util.HashSet<>();
        int recordsSent;
    }

    /** Thrown for bad tool input; the message goes back to the model as an error result. */
    static final class ToolInputException extends RuntimeException {
        ToolInputException(String message) {
            super(message);
        }
    }

    public record Result(String json, int rows) {
    }

    List<BetaTool> definitions() {
        return List.of(
                tool("search_alerts", "Find alerts in the SIEM, newest first. Filter by entity, rule, severity or status.",
                        Map.of("ip", str("Source IP of the alert"),
                                "user", str("User name on the alert"),
                                "rule_id", str("Detection rule ID, e.g. SIEM-1008"),
                                "min_severity", enumOf("Lowest severity to include", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
                                "status", enumOf("Alert status", "OPEN", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"),
                                "hours", integer("How far back to look, 1-" + MAX_HOURS + " (default 168)"),
                                "limit", integer("Rows, 1-" + MAX_ALERTS + " (default 20)")),
                        List.of()),
                tool("get_alert", "One alert in full: rule, MITRE techniques, evidence (matched conditions, window), "
                                + "status history, analyst notes, and up to 20 of the events that triggered it.",
                        Map.of("alert_id", str("Alert ID")), List.of("alert_id")),
                tool("search_events", "Raw security events, newest first. At least one of ip, user, host or event_type is "
                                + "required. ip matches source or destination.",
                        Map.of("ip", str("IP address (source or destination)"),
                                "user", str("User name"),
                                "host", str("Reporting host"),
                                "event_type", str("Event type, e.g. LOGIN_FAILURE"),
                                "hours", integer("How far back to look, 1-" + MAX_HOURS + " (default 24)"),
                                "limit", integer("Rows, 1-" + MAX_EVENTS + " (default 30)")),
                        List.of()),
                tool("event_stats", "Counts instead of rows, for large volumes: events per type, first and last seen, "
                                + "and the top counterpart IPs, users and hosts for one entity.",
                        Map.of("ip", str("IP address (source or destination)"),
                                "user", str("User name"),
                                "host", str("Reporting host"),
                                "hours", integer("How far back to look, 1-" + MAX_HOURS + " (default 24)")),
                        List.of()));
    }

    Result run(String name, Map<String, Object> input, Instant now, Evidence evidence) {
        return switch (name) {
            case "search_alerts" -> searchAlerts(input, now, evidence);
            case "get_alert" -> getAlert(input, evidence);
            case "search_events" -> searchEvents(input, now, evidence);
            case "event_stats" -> eventStats(input, now, evidence);
            default -> throw new ToolInputException("unknown tool " + name);
        };
    }

    private Result searchAlerts(Map<String, Object> in, Instant now, Evidence evidence) {
        int hours = bounded(in, "hours", 168, 1, MAX_HOURS);
        int limit = bounded(in, "limit", 20, 1, MAX_ALERTS);
        StringBuilder sql = new StringBuilder("SELECT id, created_at, rule_id, rule_name, severity, status, source_ip,"
                + " user_name, description, mitre FROM siem_alert WHERE created_at >= :since");
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("since", Timestamp.from(now.minus(Duration.ofHours(hours))));
        optional(in, "ip").ifPresent(v -> { sql.append(" AND source_ip = :ip"); p.put("ip", v); });
        optional(in, "user").ifPresent(v -> { sql.append(" AND user_name = :user"); p.put("user", v); });
        optional(in, "rule_id").ifPresent(v -> { sql.append(" AND rule_id = :rule"); p.put("rule", v); });
        optional(in, "status").ifPresent(v -> { sql.append(" AND status = :status"); p.put("status", v.toUpperCase()); });
        optional(in, "min_severity").ifPresent(v -> {
            sql.append(" AND ").append(SEVERITY_RANK).append(" >= ").append(rank(v));
        });
        sql.append(" ORDER BY created_at DESC LIMIT :limit");
        p.put("limit", limit);
        List<Map<String, Object>> rows = jdbc.sql(sql.toString()).params(p).query((rs, i) -> {
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("alert_id", rs.getString("id"));
            r.put("created_at", rs.getTimestamp("created_at").toInstant().toString());
            r.put("rule", rs.getString("rule_id") + " " + rs.getString("rule_name"));
            r.put("severity", rs.getString("severity"));
            r.put("status", rs.getString("status"));
            r.put("source_ip", rs.getString("source_ip"));
            r.put("user", rs.getString("user_name"));
            r.put("description", clip(rs.getString("description")));
            r.put("mitre", rs.getString("mitre"));
            return r;
        }).list();
        rows.forEach(r -> evidence.alertIds.add((String) r.get("alert_id")));
        return result(Map.of("hours", hours, "alerts", rows, "limit_reached", rows.size() == limit), rows.size(), evidence);
    }

    private Result getAlert(Map<String, Object> in, Evidence evidence) {
        String id = optional(in, "alert_id").orElseThrow(() -> new ToolInputException("alert_id is required"));
        var alert = jdbc.sql("SELECT id, created_at, rule_id, rule_name, rule_version, description, severity, status,"
                        + " event_type, source_ip, user_name, assigned_to, mitre, evidence FROM siem_alert WHERE id = :id")
                .param("id", id)
                .query((rs, i) -> {
                    Map<String, Object> r = new LinkedHashMap<>();
                    r.put("alert_id", rs.getString("id"));
                    r.put("created_at", rs.getTimestamp("created_at").toInstant().toString());
                    r.put("rule", rs.getString("rule_id") + " v" + rs.getInt("rule_version") + " " + rs.getString("rule_name"));
                    r.put("description", clip(rs.getString("description")));
                    r.put("severity", rs.getString("severity"));
                    r.put("status", rs.getString("status"));
                    r.put("event_type", rs.getString("event_type"));
                    r.put("source_ip", rs.getString("source_ip"));
                    r.put("user", rs.getString("user_name"));
                    r.put("assigned_to", rs.getString("assigned_to"));
                    r.put("mitre", rs.getString("mitre"));
                    r.put("evidence", rs.getString("evidence"));
                    return r;
                }).optional();
        if (alert.isEmpty()) {
            return result(Map.of("error", "no alert with id " + id), 0, evidence);
        }
        Map<String, Object> out = new LinkedHashMap<>(alert.get());
        evidence.alertIds.add(id);
        out.put("history", jdbc.sql("SELECT occurred_at, action, actor, detail FROM siem_alert_history WHERE alert_id = :id"
                        + " ORDER BY occurred_at LIMIT 20")
                .param("id", id)
                .query((rs, i) -> rs.getTimestamp("occurred_at").toInstant() + " " + rs.getString("action") + " by "
                        + rs.getString("actor") + (rs.getString("detail") == null ? "" : ": " + clip(rs.getString("detail"))))
                .list());
        out.put("analyst_notes", jdbc.sql("SELECT created_at, author, text FROM siem_alert_note WHERE alert_id = :id"
                        + " ORDER BY created_at DESC LIMIT 5")
                .param("id", id)
                .query((rs, i) -> rs.getString("author") + ": " + clip(rs.getString("text")))
                .list());
        List<String> eventIds = evidenceEventIds((String) alert.get().get("evidence"));
        List<Map<String, Object>> events = eventIds.isEmpty() ? List.of()
                : jdbc.sql(EVENT_COLUMNS + " WHERE id IN (:ids) ORDER BY timestamp LIMIT 20")
                .param("ids", eventIds.subList(0, Math.min(20, eventIds.size())))
                .query((rs, i) -> event(rs)).list();
        events.forEach(e -> evidence.eventIds.add((String) e.get("event_id")));
        out.put("evidence_events", events);
        return result(out, 1 + events.size(), evidence);
    }

    private static final String EVENT_COLUMNS = "SELECT id, timestamp, event_type, severity, source_ip, destination_ip,"
            + " destination_port, source_host, user_name, message FROM siem_event";

    private Result searchEvents(Map<String, Object> in, Instant now, Evidence evidence) {
        int hours = bounded(in, "hours", 24, 1, MAX_HOURS);
        int limit = bounded(in, "limit", 30, 1, MAX_EVENTS);
        Map<String, Object> p = new LinkedHashMap<>();
        StringBuilder where = entityFilter(in, p, true);
        p.put("from", Timestamp.from(now.minus(Duration.ofHours(hours))));
        p.put("limit", limit);
        List<Map<String, Object>> rows = jdbc.sql(EVENT_COLUMNS + " WHERE timestamp >= :from" + where
                        + " ORDER BY timestamp DESC LIMIT :limit")
                .params(p).query((rs, i) -> event(rs)).list();
        rows.forEach(e -> evidence.eventIds.add((String) e.get("event_id")));
        return result(Map.of("hours", hours, "events", rows, "limit_reached", rows.size() == limit), rows.size(), evidence);
    }

    private Result eventStats(Map<String, Object> in, Instant now, Evidence evidence) {
        int hours = bounded(in, "hours", 24, 1, MAX_HOURS);
        Map<String, Object> p = new LinkedHashMap<>();
        StringBuilder where = entityFilter(in, p, false);
        p.put("from", Timestamp.from(now.minus(Duration.ofHours(hours))));
        String base = " FROM siem_event WHERE timestamp >= :from" + where;
        List<Map<String, Object>> byType = jdbc.sql("SELECT event_type, COUNT(*) AS n, MIN(timestamp) AS first, MAX(timestamp) AS last"
                        + base + " GROUP BY event_type ORDER BY n DESC LIMIT 30")
                .params(p).query((rs, i) -> {
                    Map<String, Object> r = new LinkedHashMap<>();
                    r.put("event_type", rs.getString("event_type"));
                    r.put("events", rs.getLong("n"));
                    r.put("first_seen", rs.getTimestamp("first").toInstant().toString());
                    r.put("last_seen", rs.getTimestamp("last").toInstant().toString());
                    return r;
                }).list();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("hours", hours);
        out.put("by_event_type", byType);
        for (String col : List.of("source_ip", "destination_ip", "user_name", "source_host")) {
            out.put("top_" + col, jdbc.sql("SELECT " + col + " AS v, COUNT(*) AS n" + base + " AND " + col + " IS NOT NULL"
                            + " GROUP BY " + col + " ORDER BY n DESC LIMIT 5")
                    .params(p).query((rs, i) -> rs.getString("v") + " (" + rs.getLong("n") + ")").list());
        }
        return result(out, byType.size(), evidence);
    }

    /** At least one entity is required: an unfiltered scan of the events table is never what's needed. */
    private static StringBuilder entityFilter(Map<String, Object> in, Map<String, Object> p, boolean allowType) {
        StringBuilder where = new StringBuilder();
        optional(in, "ip").ifPresent(v -> { where.append(" AND (source_ip = :ip OR destination_ip = :ip)"); p.put("ip", v); });
        optional(in, "user").ifPresent(v -> { where.append(" AND user_name = :user"); p.put("user", v); });
        optional(in, "host").ifPresent(v -> { where.append(" AND source_host = :host"); p.put("host", v); });
        if (allowType) {
            optional(in, "event_type").ifPresent(v -> { where.append(" AND event_type = :type"); p.put("type", v); });
        }
        if (where.isEmpty()) {
            throw new ToolInputException("give at least one of ip, user, host" + (allowType ? ", event_type" : ""));
        }
        return where;
    }

    private static Map<String, Object> event(java.sql.ResultSet rs) throws java.sql.SQLException {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("event_id", rs.getString("id"));
        r.put("timestamp", rs.getTimestamp("timestamp").toInstant().toString());
        r.put("event_type", rs.getString("event_type"));
        r.put("severity", rs.getString("severity"));
        r.put("source_ip", rs.getString("source_ip"));
        r.put("destination", rs.getString("destination_ip") == null ? null
                : rs.getString("destination_ip") + (rs.getObject("destination_port") == null ? "" : ":" + rs.getInt("destination_port")));
        r.put("host", rs.getString("source_host"));
        r.put("user", rs.getString("user_name"));
        r.put("message_untrusted", clip(rs.getString("message")));
        return r;
    }

    private List<String> evidenceEventIds(String evidenceJson) {
        if (evidenceJson == null) {
            return List.of();
        }
        List<String> ids = new ArrayList<>();
        json.readTree(evidenceJson).path("eventIds").forEach(n -> ids.add(n.asString()));
        return ids;
    }

    private Result result(Object body, int rows, Evidence evidence) {
        evidence.recordsSent += rows;
        return new Result(json.writeValueAsString(body), rows);
    }

    private static java.util.Optional<String> optional(Map<String, Object> in, String key) {
        Object v = in.get(key);
        if (v == null || v.toString().isBlank()) {
            return java.util.Optional.empty();
        }
        String s = v.toString().strip();
        if (s.length() > 128) {
            throw new ToolInputException(key + " is too long");
        }
        return java.util.Optional.of(s);
    }

    private static int bounded(Map<String, Object> in, String key, int dflt, int min, int max) {
        Object v = in.get(key);
        if (v == null) {
            return dflt;
        }
        int n;
        try {
            n = v instanceof Number num ? num.intValue() : Integer.parseInt(v.toString().strip());
        } catch (NumberFormatException e) {
            throw new ToolInputException(key + " must be a whole number");
        }
        return Math.clamp(n, min, max);
    }

    private static int rank(String severity) {
        return switch (severity.toUpperCase()) {
            case "CRITICAL" -> 5;
            case "HIGH" -> 4;
            case "MEDIUM" -> 3;
            case "LOW" -> 2;
            case "INFO" -> 1;
            default -> throw new ToolInputException("unknown severity " + severity);
        };
    }

    private static String clip(String s) {
        return s == null || s.length() <= MAX_TEXT ? s : s.substring(0, MAX_TEXT) + "…";
    }

    private static BetaTool tool(String name, String description, Map<String, Map<String, Object>> props, List<String> required) {
        var properties = BetaTool.InputSchema.Properties.builder();
        new java.util.TreeMap<>(props).forEach((k, v) -> properties.putAdditionalProperty(k, JsonValue.from(v)));
        return BetaTool.builder()
                .name(name)
                .description(description)
                .inputSchema(BetaTool.InputSchema.builder()
                        .properties(properties.build())
                        .required(required)
                        .putAdditionalProperty("additionalProperties", JsonValue.from(false))
                        .build())
                .build();
    }

    private static Map<String, Object> str(String description) {
        return Map.of("type", "string", "description", description);
    }

    private static Map<String, Object> integer(String description) {
        return Map.of("type", "integer", "description", description);
    }

    private static Map<String, Object> enumOf(String description, String... values) {
        return Map.of("type", "string", "description", description, "enum", List.of(values));
    }
}
