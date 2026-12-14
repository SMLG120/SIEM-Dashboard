package com.enterprise.siem.alert;

import com.enterprise.siem.common.model.AlertEvidence;
import com.enterprise.siem.common.model.AlertStatus;
import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.MitreTechnique;
import com.enterprise.siem.common.model.SiemAlert;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * PostgreSQL is the only store: every read is a query, so nothing is limited to a recent in-memory
 * window and every replica returns the same answer.
 */
@Repository
public class AlertRepository {
    private static final String COLUMNS = """
            id, created_at, rule_id, rule_name, description, severity, event_type, event_id, source_ip,
            user_name, status, assigned_to, rule_version, mitre, evidence
            """;
    /** Sorting by severity uses this rank, so CRITICAL sorts above HIGH rather than alphabetically. */
    private static final String SEVERITY_RANK = """
            CASE severity WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END
            """;
    private static final TypeReference<List<MitreTechnique>> MITRE_LIST = new TypeReference<>() {
    };

    private final JdbcClient jdbc;
    private final ObjectMapper json;

    private final int countCap;

    public AlertRepository(JdbcClient jdbc, ObjectMapper json,
                           @Value("${siem.alerts.count-cap:10000}") int countCap) {
        this.countCap = countCap;
        this.jdbc = jdbc;
        this.json = json;
    }

    /** @return true if the alert is new, false if it already existed (Kafka redelivery). */
    public boolean insert(SiemAlert alert) {
        return jdbc.sql("""
                        INSERT INTO siem_alert (id, created_at, rule_id, rule_name, description, severity, event_type,
                                                event_id, source_ip, user_name, status, rule_version, mitre, evidence,
                                                updated_at)
                        VALUES (:id, :createdAt, :ruleId, :ruleName, :description, :severity, :eventType,
                                :eventId, :sourceIp, :userName, :status, :ruleVersion, :mitre, :evidence, :createdAt)
                        ON CONFLICT (id) DO NOTHING
                        """)
                .param("id", alert.id())
                .param("createdAt", Timestamp.from(alert.createdAt()))
                .param("ruleId", alert.ruleId())
                .param("ruleName", alert.ruleName())
                .param("description", alert.description())
                .param("severity", alert.severity().name())
                .param("eventType", alert.eventType())
                .param("eventId", alert.eventId())
                .param("sourceIp", alert.sourceIp())
                .param("userName", alert.userName())
                .param("status", (alert.status() == null ? AlertStatus.OPEN : alert.status()).name())
                .param("ruleVersion", alert.ruleVersion())
                .param("mitre", alert.mitre().isEmpty() ? null : json.writeValueAsString(alert.mitre()))
                .param("evidence", alert.evidence() == null ? null : json.writeValueAsString(alert.evidence()))
                .update() == 1;
    }

    public Optional<AlertDetail> findDetail(String id) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM siem_alert WHERE id = :id")
                .param("id", id)
                .query(this::detail)
                .optional()
                .map(d -> new AlertDetail(d.alert(), d.assignedTo(), notesFor(List.of(id)).getOrDefault(id, List.of())));
    }

    public Optional<SiemAlert> findById(String id) {
        return findDetail(id).map(AlertDetail::alert);
    }

    /** Current status, read with a row lock so concurrent transitions serialise. */
    public Optional<AlertStatus> lockStatus(String id) {
        return jdbc.sql("SELECT status FROM siem_alert WHERE id = :id FOR UPDATE")
                .param("id", id)
                .query((rs, n) -> AlertStatus.valueOf(rs.getString("status")))
                .optional();
    }

    public void updateStatus(String id, AlertStatus status, Instant at) {
        jdbc.sql("UPDATE siem_alert SET status = :status, updated_at = :at WHERE id = :id")
                .param("status", status.name())
                .param("at", Timestamp.from(at))
                .param("id", id)
                .update();
    }

    /** Kept for existing callers/tests. */
    public void updateStatus(SiemAlert alert) {
        updateStatus(alert.id(), alert.status(), Instant.now());
    }

    public void assign(String id, String assignedTo) {
        jdbc.sql("UPDATE siem_alert SET assigned_to = :assignedTo, updated_at = :at WHERE id = :id")
                .param("assignedTo", assignedTo)
                .param("at", Timestamp.from(Instant.now()))
                .param("id", id)
                .update();
    }

    public void insertNote(String alertId, AlertNote note) {
        jdbc.sql("""
                        INSERT INTO siem_alert_note (id, alert_id, author, text, created_at)
                        VALUES (:id, :alertId, :author, :text, :createdAt)
                        ON CONFLICT (id) DO NOTHING
                        """)
                .param("id", note.id())
                .param("alertId", alertId)
                .param("author", note.author())
                .param("text", note.text())
                .param("createdAt", Timestamp.from(note.createdAt()))
                .update();
    }

    public void appendHistory(AlertHistoryEntry entry) {
        jdbc.sql("""
                        INSERT INTO siem_alert_history (alert_id, action, from_status, to_status, actor, detail, occurred_at)
                        VALUES (:alertId, :action, :from, :to, :actor, :detail, :at)
                        """)
                .param("alertId", entry.alertId())
                .param("action", entry.action())
                .param("from", entry.fromStatus() == null ? null : entry.fromStatus().name())
                .param("to", entry.toStatus() == null ? null : entry.toStatus().name())
                .param("actor", entry.actor())
                .param("detail", entry.detail())
                .param("at", Timestamp.from(entry.occurredAt()))
                .update();
    }

    public List<AlertHistoryEntry> history(String alertId) {
        return jdbc.sql("""
                        SELECT alert_id, action, from_status, to_status, actor, detail, occurred_at
                        FROM siem_alert_history WHERE alert_id = :id ORDER BY occurred_at, id
                        """)
                .param("id", alertId)
                .query((rs, n) -> new AlertHistoryEntry(
                        rs.getString("alert_id"),
                        rs.getString("action"),
                        rs.getString("from_status") == null ? null : AlertStatus.valueOf(rs.getString("from_status")),
                        rs.getString("to_status") == null ? null : AlertStatus.valueOf(rs.getString("to_status")),
                        rs.getString("actor"),
                        rs.getString("detail"),
                        rs.getTimestamp("occurred_at").toInstant()))
                .list();
    }

    /** Filtered, sorted page. Every filter value is a bound parameter. */
    public Page search(AlertQuery query) {
        List<String> where = new ArrayList<>();
        Map<String, Object> params = new LinkedHashMap<>();
        if (query.statuses() != null && !query.statuses().isEmpty()) {
            where.add("status IN (:statuses)");
            params.put("statuses", query.statuses().stream().map(Enum::name).toList());
        }
        if (query.severities() != null && !query.severities().isEmpty()) {
            where.add("severity IN (:severities)");
            params.put("severities", query.severities().stream().map(Enum::name).toList());
        }
        if (query.ruleId() != null) {
            where.add("rule_id = :ruleId");
            params.put("ruleId", query.ruleId());
        }
        if (query.assignedTo() != null) {
            where.add("assigned_to = :assignedTo");
            params.put("assignedTo", query.assignedTo());
        }
        if (query.sourceIp() != null) {
            where.add("source_ip = :sourceIp");
            params.put("sourceIp", query.sourceIp());
        }
        if (query.from() != null) {
            where.add("created_at >= :from");
            params.put("from", Timestamp.from(query.from()));
        }
        String filter = where.isEmpty() ? "" : " WHERE " + String.join(" AND ", where);
        String order = query.sort() == Sort.SEVERITY
                ? SEVERITY_RANK + " DESC, created_at DESC, id DESC"
                : "created_at DESC, id DESC";

        // Counting every match costs a scan of all of them on every request; past the cap the exact
        // number doesn't change what a person does, so the count stops there (F9).
        long total = -1;
        boolean totalExact = true;
        if (query.countTotal()) {
            Map<String, Object> countParams = new LinkedHashMap<>(params);
            countParams.put("cap", countCap + 1);
            long counted = jdbc.sql("SELECT COUNT(*) FROM (SELECT 1 FROM siem_alert" + filter + " LIMIT :cap) AS capped")
                    .params(countParams).query(Long.class).single();
            totalExact = counted <= countCap;
            total = Math.min(counted, countCap);
        }

        // Keyset: continue strictly after the cursor's row in the same order (an index range scan).
        // Without a cursor, the legacy page number still works (OFFSET) for older clients.
        Map<String, Object> pageParams = new LinkedHashMap<>(params);
        String pageFilter = filter;
        long offset = (long) query.page() * query.size();
        if (query.after() != null) {
            String key = query.sort() == Sort.SEVERITY
                    ? "(" + SEVERITY_RANK + ", created_at, id) < (:afterRank, :afterAt, :afterId)"
                    : "(created_at, id) < (:afterAt, :afterId)";
            pageFilter = (filter.isEmpty() ? " WHERE " : filter + " AND ") + key;
            pageParams.put("afterRank", query.after().rank());
            pageParams.put("afterAt", Timestamp.from(query.after().createdAt()));
            pageParams.put("afterId", query.after().id());
            offset = 0;
        }
        pageParams.put("limit", query.size() + 1); // one extra row says whether a next page exists
        pageParams.put("offset", offset);
        List<SiemAlert> rows = jdbc.sql("SELECT " + COLUMNS + " FROM siem_alert" + pageFilter
                        + " ORDER BY " + order + " LIMIT :limit OFFSET :offset")
                .params(pageParams)
                .query(this::detail)
                .list().stream().map(AlertDetail::alert).toList();
        boolean more = rows.size() > query.size();
        List<SiemAlert> items = more ? rows.subList(0, query.size()) : rows;
        String nextCursor = more ? AlertCursor.after(items.getLast(), query.sort()).encode() : null;
        return new Page(items, total, totalExact, query.page(), query.size(), nextCursor);
    }

    public List<AlertDetail> recent(int limit) {
        List<AlertDetail> base = jdbc.sql("SELECT " + COLUMNS + " FROM siem_alert ORDER BY created_at DESC, id DESC LIMIT :limit")
                .param("limit", limit)
                .query(this::detail)
                .list();
        Map<String, List<AlertNote>> notes = notesFor(base.stream().map(d -> d.alert().id()).toList());
        return base.stream()
                .map(d -> new AlertDetail(d.alert(), d.assignedTo(), notes.getOrDefault(d.alert().id(), List.of())))
                .toList();
    }

    public Summary summary() {
        Map<String, Long> byStatus = new LinkedHashMap<>();
        jdbc.sql("SELECT status, COUNT(*) AS n FROM siem_alert GROUP BY status")
                .query((rs, n) -> Map.entry(rs.getString("status"), rs.getLong("n"))).list()
                .forEach(e -> byStatus.put(e.getKey(), e.getValue()));
        Map<String, Long> openBySeverity = new LinkedHashMap<>();
        jdbc.sql("SELECT severity, COUNT(*) AS n FROM siem_alert WHERE status <> 'RESOLVED' GROUP BY severity")
                .query((rs, n) -> Map.entry(rs.getString("severity"), rs.getLong("n"))).list()
                .forEach(e -> openBySeverity.put(e.getKey(), e.getValue()));
        List<RuleCount> topRules = jdbc.sql("""
                        SELECT rule_id, MAX(rule_name) AS rule_name, COUNT(*) AS n FROM siem_alert
                        GROUP BY rule_id ORDER BY n DESC, rule_id LIMIT 10
                        """)
                .query((rs, n) -> new RuleCount(rs.getString("rule_id"), rs.getString("rule_name"), rs.getLong("n")))
                .list();
        long total = byStatus.values().stream().mapToLong(Long::longValue).sum();
        return new Summary(total, byStatus, openBySeverity, topRules);
    }

    /**
     * Alerts per MITRE technique since {@code since} (ATT&CK coverage view, V3 Phase 5). The mapping is
     * stored as JSON text on each alert; this unnests it. Uses the created_at index for the time range.
     */
    public List<TechniqueCount> techniqueCounts(Instant since) {
        return jdbc.sql("""
                        SELECT m->>'techniqueId' AS technique_id, m->>'tactic' AS tactic,
                               COUNT(*) AS alerts, MAX(a.created_at) AS last_seen
                        FROM siem_alert a, jsonb_array_elements(a.mitre::jsonb) m
                        WHERE a.mitre IS NOT NULL AND a.created_at >= :since
                        GROUP BY 1, 2
                        ORDER BY alerts DESC""")
                .param("since", java.sql.Timestamp.from(since))
                .query((rs, n) -> new TechniqueCount(rs.getString("technique_id"), rs.getString("tactic"),
                        rs.getLong("alerts"), rs.getTimestamp("last_seen").toInstant()))
                .list();
    }

    /**
     * Forensic timeline (Phase 5): alerts about an IP or a user in [from, to), newest first, with their
     * workflow history. Fetches limit + 1 rows to report truncation without a count.
     */
    public Timeline timeline(String ip, String user, Instant from, Instant to, int limit) {
        List<String> subject = new ArrayList<>();
        Map<String, Object> params = new LinkedHashMap<>();
        if (ip != null) {
            subject.add("source_ip = :ip");
            params.put("ip", ip);
        }
        if (user != null) {
            subject.add("user_name = :user");
            params.put("user", user);
        }
        if (subject.isEmpty()) {
            throw new IllegalArgumentException("ip or user is required");
        }
        params.put("from", Timestamp.from(from));
        params.put("to", Timestamp.from(to));
        params.put("limit", limit + 1);
        List<AlertDetail> rows = jdbc.sql("SELECT " + COLUMNS + " FROM siem_alert WHERE (" + String.join(" OR ", subject)
                        + ") AND created_at >= :from AND created_at < :to ORDER BY created_at DESC, id DESC LIMIT :limit")
                .params(params).query(this::detail).list();
        boolean truncated = rows.size() > limit;
        List<AlertDetail> alerts = truncated ? rows.subList(0, limit) : rows;
        List<AlertHistoryEntry> history = alerts.isEmpty() ? List.of() : jdbc.sql("""
                        SELECT alert_id, action, from_status, to_status, actor, detail, occurred_at
                        FROM siem_alert_history WHERE alert_id IN (:ids) ORDER BY occurred_at, id""")
                .param("ids", alerts.stream().map(a -> a.alert().id()).toList())
                .query((rs, n) -> new AlertHistoryEntry(rs.getString("alert_id"), rs.getString("action"),
                        rs.getString("from_status") == null ? null : AlertStatus.valueOf(rs.getString("from_status")),
                        rs.getString("to_status") == null ? null : AlertStatus.valueOf(rs.getString("to_status")),
                        rs.getString("actor"), rs.getString("detail"), rs.getTimestamp("occurred_at").toInstant()))
                .list();
        return new Timeline(alerts, history, truncated);
    }

    /**
     * Attack graph overlay (Phase 5): alert count, highest severity and last alert per IP and per user in
     * [from, to). One grouped query per kind, on the (column, created_at) indexes.
     */
    public List<EntityAlerts> entityAlerts(Collection<String> ips, Collection<String> users, Instant from, Instant to) {
        List<EntityAlerts> out = new ArrayList<>();
        if (!ips.isEmpty()) {
            out.addAll(entityAlerts("ip", "source_ip", ips, from, to));
        }
        if (!users.isEmpty()) {
            out.addAll(entityAlerts("user", "user_name", users, from, to));
        }
        return out;
    }

    private List<EntityAlerts> entityAlerts(String kind, String column, Collection<String> values, Instant from, Instant to) {
        // column is one of two constants above, never request input.
        return jdbc.sql("SELECT " + column + " AS value, COUNT(*) AS alerts, MAX(" + SEVERITY_RANK + ") AS max_rank,"
                        + " MAX(created_at) AS last_alert FROM siem_alert WHERE " + column + " IN (:values)"
                        + " AND created_at >= :from AND created_at < :to GROUP BY " + column)
                .param("values", values)
                .param("from", Timestamp.from(from))
                .param("to", Timestamp.from(to))
                .query((rs, n) -> new EntityAlerts(kind, rs.getString("value"), rs.getLong("alerts"),
                        SEVERITY_BY_RANK.get(rs.getInt("max_rank")), rs.getTimestamp("last_alert").toInstant()))
                .list();
    }

    /** Geo map (Phase 5): the source IPs with the most alerts since {@code since}. */
    public List<EntityAlerts> topSources(Instant since, int limit) {
        return jdbc.sql("SELECT source_ip AS value, COUNT(*) AS alerts, MAX(" + SEVERITY_RANK + ") AS max_rank,"
                        + " MAX(created_at) AS last_alert FROM siem_alert WHERE source_ip IS NOT NULL AND source_ip <> ''"
                        + " AND created_at >= :since GROUP BY source_ip ORDER BY alerts DESC, last_alert DESC LIMIT :limit")
                .param("since", Timestamp.from(since))
                .param("limit", limit)
                .query((rs, n) -> new EntityAlerts("ip", rs.getString("value"), rs.getLong("alerts"),
                        SEVERITY_BY_RANK.get(rs.getInt("max_rank")), rs.getTimestamp("last_alert").toInstant()))
                .list();
    }

    private static final Map<Integer, EventSeverity> SEVERITY_BY_RANK = Map.of(
            5, EventSeverity.CRITICAL, 4, EventSeverity.HIGH, 3, EventSeverity.MEDIUM, 2, EventSeverity.LOW, 1, EventSeverity.INFO);

    public record EntityAlerts(String kind, String value, long alerts, EventSeverity maxSeverity, Instant lastAlert) {
    }

    public record Timeline(List<AlertDetail> alerts, List<AlertHistoryEntry> history, boolean truncated) {
    }

    public record TechniqueCount(String techniqueId, String tactic, long alerts, Instant lastSeen) {
    }

    public long count() {
        Long value = jdbc.sql("SELECT COUNT(*) FROM siem_alert").query(Long.class).single();
        return value == null ? 0L : value;
    }

    private Map<String, List<AlertNote>> notesFor(Collection<String> ids) {
        if (ids.isEmpty()) {
            return Map.of();
        }
        return jdbc.sql("""
                        SELECT id, alert_id, author, text, created_at FROM siem_alert_note
                        WHERE alert_id IN (:ids) ORDER BY created_at ASC, id ASC
                        """)
                .param("ids", ids)
                .query((rs, rowNum) -> Map.entry(rs.getString("alert_id"), new AlertNote(
                        rs.getString("id"), rs.getString("author"), rs.getString("text"),
                        rs.getTimestamp("created_at").toInstant())))
                .list().stream()
                .collect(Collectors.groupingBy(Map.Entry::getKey, LinkedHashMap::new,
                        Collectors.mapping(Map.Entry::getValue, Collectors.toList())));
    }

    private AlertDetail detail(ResultSet rs, int rowNum) throws SQLException {
        String mitre = rs.getString("mitre");
        String evidence = rs.getString("evidence");
        Object version = rs.getObject("rule_version");
        SiemAlert alert = new SiemAlert(
                rs.getString("id"),
                rs.getTimestamp("created_at").toInstant(),
                rs.getString("rule_id"),
                rs.getString("rule_name"),
                rs.getString("description"),
                EventSeverity.valueOf(rs.getString("severity")),
                rs.getString("event_type"),
                rs.getString("event_id"),
                rs.getString("source_ip"),
                rs.getString("user_name"),
                AlertStatus.valueOf(rs.getString("status")),
                version == null ? null : ((Number) version).intValue(),
                mitre == null ? List.of() : json.readValue(mitre, MITRE_LIST),
                evidence == null ? null : json.readValue(evidence, AlertEvidence.class),
                evidence == null ? 1 : SiemAlert.CURRENT_SCHEMA_VERSION);
        return new AlertDetail(alert, rs.getString("assigned_to"), List.of());
    }


    public enum Sort { CREATED, SEVERITY }

    public record AlertQuery(List<AlertStatus> statuses, List<EventSeverity> severities, String ruleId,
                             String assignedTo, String sourceIp, Instant from, Sort sort, int page, int size,
                             AlertCursor after, boolean countTotal) {
    }

    /**
     * @param total      matches, exact up to the count cap; -1 when not requested
     * @param totalExact false when there are more matches than {@code total}
     * @param nextCursor pass as {@code cursor} for the next page; null on the last page
     */
    public record Page(List<SiemAlert> items, long total, boolean totalExact, int page, int size, String nextCursor) {
    }

    public record RuleCount(String ruleId, String ruleName, long alerts) {
    }

    public record Summary(long total, Map<String, Long> byStatus, Map<String, Long> openBySeverity,
                          List<RuleCount> topRules) {
    }
}
