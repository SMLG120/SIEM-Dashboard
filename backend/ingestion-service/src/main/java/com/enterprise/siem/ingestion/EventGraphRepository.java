package com.enterprise.siem.ingestion;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Attack graph (Phase 5): which IPs, users and hosts are linked by events, starting from seed entities
 * and expanding hop by hop. Postgres does the aggregation (GROUP BY over the timeline indexes), so the
 * service handles at most a few hundred grouped rows per hop instead of raw events.
 *
 * <p>Edges, all derived from single events:
 * <ul>
 *   <li>{@code NETWORK} source IP → destination IP (ports and event types on the edge)</li>
 *   <li>{@code ACTED_AS} source IP → user: the event from that IP was by, or about, that user</li>
 *   <li>{@code ON_HOST} user → host: the user's event was reported by that host</li>
 * </ul>
 * These are correlations in the data, not proof of an attack path; the UI says so.
 */
@Repository
public class EventGraphRepository {
    static final int MAX_FRONTIER = 200;

    private final JdbcClient jdbc;

    public EventGraphRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public Graph expand(Collection<String> seeds, Instant from, Instant to, int hops, int maxEdges) {
        Map<String, Node> nodes = new LinkedHashMap<>();
        Map<String, Edge> edges = new LinkedHashMap<>();
        for (String seed : seeds) {
            nodes.put(seed, new Node(seed, 0, true));
        }
        Set<String> frontier = new LinkedHashSet<>(seeds);
        // A grouped row can match the frontier of several hops (an edge into a new node is found again when
        // that node is expanded). Merge each row once, or its events are counted twice.
        Set<Row> merged = new java.util.HashSet<>();
        boolean truncated = false;
        for (int hop = 1; hop <= hops && !frontier.isEmpty() && !truncated; hop++) {
            Set<String> next = new LinkedHashSet<>();
            int remaining = maxEdges - edges.size();
            List<Row> rows = aggregate(frontier, from, to, remaining * 3 + 1);
            for (Row row : rows) {
                if (!merged.add(row)) {
                    continue;
                }
                for (Edge candidate : row.edges()) {
                    Edge existing = edges.get(candidate.key());
                    if (existing == null && edges.size() >= maxEdges) {
                        truncated = true;
                        continue;
                    }
                    edges.merge(candidate.key(), candidate, Edge::plus);
                    for (String end : List.of(candidate.source(), candidate.target())) {
                        if (!nodes.containsKey(end)) {
                            nodes.put(end, new Node(end, hop, false));
                            next.add(end);
                        }
                    }
                }
            }
            if (rows.size() > remaining * 3) {
                truncated = true;
            }
            frontier = next.size() > MAX_FRONTIER ? new LinkedHashSet<>(next.stream().limit(MAX_FRONTIER).toList()) : next;
            if (next.size() > MAX_FRONTIER && hop < hops) {
                truncated = true;
            }
        }
        // Event counts per node, from the edges that touch it.
        Map<String, Long> touching = new LinkedHashMap<>();
        for (Edge e : edges.values()) {
            touching.merge(e.source(), e.events(), Long::sum);
            touching.merge(e.target(), e.events(), Long::sum);
        }
        List<Node> outNodes = nodes.values().stream()
                .map(n -> n.withEvents(touching.getOrDefault(n.id(), 0L))).toList();
        return new Graph(outNodes, List.copyOf(edges.values()), truncated);
    }

    private List<Row> aggregate(Set<String> frontier, Instant from, Instant to, int limit) {
        Map<String, List<String>> byKind = new TreeMap<>();
        for (String id : frontier) {
            int colon = id.indexOf(':');
            byKind.computeIfAbsent(id.substring(0, colon), k -> new ArrayList<>()).add(id.substring(colon + 1));
        }
        List<String> where = new ArrayList<>();
        Map<String, Object> params = new LinkedHashMap<>();
        if (byKind.containsKey("ip")) {
            where.add("source_ip IN (:ips) OR destination_ip IN (:ips)");
            params.put("ips", byKind.get("ip"));
        }
        if (byKind.containsKey("user")) {
            where.add("user_name IN (:users)");
            params.put("users", byKind.get("user"));
        }
        if (byKind.containsKey("host")) {
            where.add("source_host IN (:hosts)");
            params.put("hosts", byKind.get("host"));
        }
        if (where.isEmpty()) {
            return List.of();
        }
        params.put("from", Timestamp.from(from));
        params.put("to", Timestamp.from(to));
        params.put("limit", limit);
        return jdbc.sql("""
                        SELECT source_ip, destination_ip, destination_port, user_name, source_host, event_type,
                               COUNT(*) AS events, MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen
                        FROM siem_event
                        WHERE timestamp >= :from AND timestamp < :to AND (""" + String.join(" OR ", where) + """
                        )
                        GROUP BY source_ip, destination_ip, destination_port, user_name, source_host, event_type
                        ORDER BY events DESC, last_seen DESC
                        LIMIT :limit""")
                .params(params)
                .query((rs, n) -> new Row(rs.getString("source_ip"), rs.getString("destination_ip"),
                        rs.getObject("destination_port", Integer.class), rs.getString("user_name"),
                        rs.getString("source_host"), rs.getString("event_type"), rs.getLong("events"),
                        rs.getTimestamp("first_seen").toInstant(), rs.getTimestamp("last_seen").toInstant()))
                .list();
    }

    record Row(String sourceIp, String destinationIp, Integer port, String user, String host, String eventType,
               long events, Instant firstSeen, Instant lastSeen) {
        List<Edge> edges() {
            List<Edge> out = new ArrayList<>(3);
            if (present(sourceIp) && present(destinationIp) && !sourceIp.equals(destinationIp)) {
                out.add(edge("ip:" + sourceIp, "ip:" + destinationIp, EdgeKind.NETWORK));
            }
            if (present(sourceIp) && present(user)) {
                out.add(edge("ip:" + sourceIp, "user:" + user, EdgeKind.ACTED_AS));
            }
            if (present(user) && present(host)) {
                out.add(edge("user:" + user, "host:" + host, EdgeKind.ON_HOST));
            }
            return out;
        }

        private Edge edge(String source, String target, EdgeKind kind) {
            Set<Integer> ports = new TreeSet<>();
            if (kind == EdgeKind.NETWORK && port != null) {
                ports.add(port);
            }
            return new Edge(source, target, kind, events, new TreeMap<>(Map.of(eventType, events)), ports, firstSeen, lastSeen);
        }

        private static boolean present(String value) {
            return value != null && !value.isBlank();
        }
    }

    public enum EdgeKind { NETWORK, ACTED_AS, ON_HOST }

    /** {@code id} is "ip:…", "user:…" or "host:…". {@code hop} 0 = seed. */
    public record Node(String id, String kind, String value, int hop, boolean seed, long events) {
        Node(String id, int hop, boolean seed) {
            this(id, id.substring(0, id.indexOf(':')), id.substring(id.indexOf(':') + 1), hop, seed, 0);
        }

        Node withEvents(long count) {
            return new Node(id, kind, value, hop, seed, count);
        }
    }

    public record Edge(String source, String target, EdgeKind kind, long events, Map<String, Long> eventTypes,
                       Set<Integer> ports, Instant firstSeen, Instant lastSeen) {
        String key() {
            return kind + "|" + source + "|" + target;
        }

        Edge plus(Edge other) {
            Map<String, Long> types = new TreeMap<>(eventTypes);
            other.eventTypes.forEach((k, v) -> types.merge(k, v, Long::sum));
            Set<Integer> allPorts = new TreeSet<>(ports);
            allPorts.addAll(other.ports);
            return new Edge(source, target, kind, events + other.events, types, allPorts,
                    firstSeen.isBefore(other.firstSeen) ? firstSeen : other.firstSeen,
                    lastSeen.isAfter(other.lastSeen) ? lastSeen : other.lastSeen);
        }
    }

    public record Graph(List<Node> nodes, List<Edge> edges, boolean truncated) {
    }
}
