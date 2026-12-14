package com.enterprise.siem.ingestion;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Explainable user behaviour analytics (Phase 5). Compares each user's activity in a recent window
 * with the same user's own history (the baseline) and scores it with fixed, documented checks.
 *
 * <p>There is no model: every point of a score comes from one {@link Finding} that names the check,
 * its threshold and the numbers that tripped it, so an analyst can verify it against the timeline.
 *
 * <pre>
 *  check            weight  fires when (window W vs baseline B = the days before W)
 *  NEW_SOURCE_IP      25    an IP the user had no events from in B, if B had at most 5 distinct IPs
 *  NEW_HOST           15    a host the user had no events on in B, if B had at most 5 distinct hosts
 *  NEW_EVENT_TYPE     20    an event type the user never produced in B
 *  RARE_HOURS         15    ≥ 3 events in hours of day (UTC) that held < 2% of the user's B activity
 *  VOLUME_SPIKE       20    events per day in W ≥ 3 standard deviations above B's daily mean
 *  FAILURE_SPIKE      25    ≥ 5 failures and failures per day ≥ 3 standard deviations above B's
 * </pre>
 * Novelty and hour checks need a baseline of ≥ 50 events on ≥ 7 days; without it the user gets a
 * NO_BASELINE note (weight 0) instead of being flagged for everything being "new". Scores cap at 100.
 *
 * <p>Hours and days are computed in SQL on the stored timestamps, which are UTC wall-clock time
 * ({@code timestamp without time zone} written by JVMs running in UTC, as the containers and tests do).
 * The user's own time zone is unknown, so "03:00" means 03:00 UTC.
 */
@Service
public class UebaService {
    static final int MIN_BASELINE_EVENTS = 50;
    static final int MIN_BASELINE_DAYS = 7;
    static final double RARE_HOUR_SHARE = 0.02;
    static final int MIN_RARE_HOUR_EVENTS = 3;
    static final double Z_THRESHOLD = 3.0;
    static final int MIN_FAILURES = 5;
    static final int MAX_USERS = 500;
    /** New IPs and hosts count only for users whose history had at most this many distinct values. */
    static final int STABLE_MAX_VALUES = 5;
    private static final String FAILURE = "(event_type LIKE '%FAILURE%' OR event_type LIKE '%FAILED%')";

    private final JdbcClient jdbc;

    public UebaService(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public enum Check {
        NEW_SOURCE_IP(25), NEW_HOST(15), NEW_EVENT_TYPE(20), RARE_HOURS(15), VOLUME_SPIKE(20), FAILURE_SPIKE(25), NO_BASELINE(0);

        final int weight;

        Check(int weight) {
            this.weight = weight;
        }
    }

    public record Finding(Check check, int weight, String summary, Map<String, Object> evidence) {
    }

    public record UserRisk(String user, int score, long windowEvents, long baselineEvents, int baselineActiveDays,
                           List<Finding> findings) {
    }

    /** Hour-of-day (UTC) and per-day counts, for the detail charts. */
    public record UserProfile(UserRisk risk, Instant windowStart, Instant windowEnd, Instant baselineStart,
                              long[] baselineByHour, long[] windowByHour, List<DayCount> baselineDays) {
    }

    public record DayCount(Instant day, long events, long failures) {
    }

    public record Ranking(Instant windowStart, Instant windowEnd, Instant baselineStart, int usersActive,
                          boolean usersTruncated, List<UserRisk> users) {
    }

    static final Duration CACHE_TTL = Duration.ofMinutes(5);
    private final java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.CompletableFuture<Ranking>> cache =
            new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * The ranking reads every event of every active user in the baseline (one scan, ~1-2 s on 1 M events),
     * and a 30-day baseline barely moves in minutes, so it is computed at most once per 5 minutes per
     * window. Concurrent requests share the same computation; a failure is not cached.
     */
    public Ranking cachedRank(Duration window, Duration baseline) {
        String key = window + "|" + baseline;
        Instant now = Instant.now();
        var existing = cache.get(key);
        if (existing != null && existing.isDone() && !existing.isCompletedExceptionally()
                && existing.join().windowEnd().plus(CACHE_TTL).isAfter(now)) {
            return existing.join();
        }
        var mine = new java.util.concurrent.CompletableFuture<Ranking>();
        var current = cache.compute(key, (k, v) ->
                v != null && (!v.isDone() || (!v.isCompletedExceptionally() && v.join().windowEnd().plus(CACHE_TTL).isAfter(now))) ? v : mine);
        if (current == mine) {
            try {
                mine.complete(rank(now, window, baseline));
            } catch (RuntimeException e) {
                mine.completeExceptionally(e);
                cache.remove(key, mine);
                throw e;
            }
        }
        try {
            return current.join();
        } catch (java.util.concurrent.CompletionException e) {
            throw e.getCause() instanceof RuntimeException r ? r : e;
        }
    }

    /** All users active in the window, highest score first. */
    public Ranking rank(Instant now, Duration window, Duration baseline) {
        Instant wStart = now.minus(window);
        Instant bStart = wStart.minus(baseline);
        List<String> active = jdbc.sql("""
                        SELECT user_name FROM siem_event
                        WHERE timestamp >= :wStart AND timestamp < :wEnd AND user_name IS NOT NULL AND user_name <> ''
                        GROUP BY user_name ORDER BY COUNT(*) DESC LIMIT :limit""")
                .param("wStart", ts(wStart)).param("wEnd", ts(now)).param("limit", MAX_USERS + 1)
                .query(String.class).list();
        boolean truncated = active.size() > MAX_USERS;
        List<String> users = truncated ? active.subList(0, MAX_USERS) : active;
        Map<String, Stats> stats = load(users, bStart, wStart, now);
        List<UserRisk> ranked = users.stream()
                .map(u -> score(u, stats.getOrDefault(u, new Stats()), window, baseline))
                .sorted(Comparator.comparingInt(UserRisk::score).reversed().thenComparing(UserRisk::windowEvents, Comparator.reverseOrder()))
                .toList();
        return new Ranking(wStart, now, bStart, users.size(), truncated, ranked);
    }

    public UserProfile profile(String user, Instant now, Duration window, Duration baseline) {
        Instant wStart = now.minus(window);
        Instant bStart = wStart.minus(baseline);
        Stats s = load(List.of(user), bStart, wStart, now).getOrDefault(user, new Stats());
        List<DayCount> days = new ArrayList<>();
        long baselineDays = baseline.toDays();
        Instant firstDay = bStart.truncatedTo(java.time.temporal.ChronoUnit.DAYS);
        for (long d = 0; d <= baselineDays; d++) {
            Instant day = firstDay.plus(Duration.ofDays(d));
            if (!day.isBefore(wStart)) break;
            long[] c = s.days.getOrDefault(day, new long[2]);
            days.add(new DayCount(day, c[0], c[1]));
        }
        return new UserProfile(score(user, s, window, baseline), wStart, now, bStart, s.baselineHours, s.windowHours, days);
    }

    /** Per-user aggregates for both periods. */
    static final class Stats {
        final Map<String, Novelty> novelty = new HashMap<>();       // "ip" | "host" | "type"
        final long[] windowHours = new long[24];
        final long[] baselineHours = new long[24];
        final Map<Instant, long[]> days = new HashMap<>();          // baseline day -> {events, failures}
        long windowEvents;
        long windowFailures;
        long baselineEvents;
    }

    /** Values used in the window but never in the baseline, and how many distinct values the baseline had. */
    record Novelty(long baselineDistinct, List<String> newValues, long newCount, long newEvents) {
    }

    /**
     * Five aggregate queries (IP, host and event-type novelty, hours, days). Each novelty query
     * groups by (user, value) and reduces that to one summary row per user inside Postgres, so the service
     * receives a few rows per user however many IPs they used. A single GROUPING SETS scan was measured
     * slower (11 s vs 5 s on 1 M events): its plan sorts the ~1 M (user, IP) groups instead of hashing them.
     */
    private Map<String, Stats> load(List<String> users, Instant bStart, Instant wStart, Instant wEnd) {
        Map<String, Stats> out = new HashMap<>();
        if (users.isEmpty()) {
            return out;
        }
        Map<String, Object> p = Map.of("users", users, "bStart", ts(bStart), "wStart", ts(wStart), "wEnd", ts(wEnd));
        for (String[] dim : new String[][]{{"ip", "source_ip"}, {"host", "source_host"}, {"type", "event_type"}}) {
            jdbc.sql("SELECT user_name, COUNT(*) FILTER (WHERE b > 0) AS baseline_distinct,"
                            + " COUNT(*) FILTER (WHERE w > 0 AND b = 0) AS new_count,"
                            + " COALESCE(SUM(w) FILTER (WHERE b = 0), 0) AS new_events,"
                            // "[1 : 10]" with spaces: Spring would read "[1:10]" as a parameter named ":10".
                            + " (ARRAY_AGG(value ORDER BY w DESC, value) FILTER (WHERE w > 0 AND b = 0))[1 : 10] AS new_values"
                            + " FROM (SELECT user_name, " + dim[1] + " AS value,"
                            + "   COUNT(*) FILTER (WHERE timestamp >= :wStart) AS w, COUNT(*) FILTER (WHERE timestamp < :wStart) AS b"
                            + "   FROM siem_event WHERE user_name IN (:users) AND timestamp >= :bStart AND timestamp < :wEnd"
                            + "   AND " + dim[1] + " IS NOT NULL AND " + dim[1] + " <> ''"
                            + "   GROUP BY user_name, " + dim[1] + ") v"
                            + " GROUP BY user_name")
                    .params(p)
                    .query(rs -> {
                        Stats s = out.computeIfAbsent(rs.getString("user_name"), k -> new Stats());
                        java.sql.Array values = rs.getArray("new_values");
                        List<String> list = values == null ? List.of() : List.of((String[]) values.getArray());
                        s.novelty.put(dim[0], new Novelty(rs.getLong("baseline_distinct"), list,
                                rs.getLong("new_count"), rs.getLong("new_events")));
                    });
        }
        // Hours and days separately: grouped together they returned up to users × days × 24 rows (364k for
        // 490 users), which the driver buffers in the heap of a 448 MB container. Apart it is users × (24 + days).
        jdbc.sql("SELECT user_name, EXTRACT(HOUR FROM timestamp)::int AS h,"
                        + " COUNT(*) FILTER (WHERE timestamp >= :wStart) AS w, COUNT(*) FILTER (WHERE timestamp < :wStart) AS b,"
                        + " COUNT(*) FILTER (WHERE timestamp >= :wStart AND " + FAILURE + ") AS wf"
                        + " FROM siem_event WHERE user_name IN (:users) AND timestamp >= :bStart AND timestamp < :wEnd"
                        + " GROUP BY user_name, h")
                .params(p)
                .query(rs -> {
                    Stats s = out.computeIfAbsent(rs.getString("user_name"), k -> new Stats());
                    int h = rs.getInt("h");
                    s.windowHours[h] += rs.getLong("w");
                    s.baselineHours[h] += rs.getLong("b");
                    s.windowEvents += rs.getLong("w");
                    s.baselineEvents += rs.getLong("b");
                    s.windowFailures += rs.getLong("wf");
                });
        jdbc.sql("SELECT user_name, date_trunc('day', timestamp) AS d, COUNT(*) AS n,"
                        + " COUNT(*) FILTER (WHERE " + FAILURE + ") AS f"
                        + " FROM siem_event WHERE user_name IN (:users) AND timestamp >= :bStart AND timestamp < :wStart"
                        + " GROUP BY user_name, d")
                .params(p)
                .query(rs -> {
                    Stats s = out.computeIfAbsent(rs.getString("user_name"), k -> new Stats());
                    s.days.put(rs.getTimestamp("d").toInstant(), new long[]{rs.getLong("n"), rs.getLong("f")});
                });
        return out;
    }

    static UserRisk score(String user, Stats s, Duration window, Duration baseline) {
        List<Finding> findings = new ArrayList<>();
        int activeDays = (int) s.days.values().stream().filter(c -> c[0] > 0).count();
        boolean hasBaseline = s.baselineEvents >= MIN_BASELINE_EVENTS && activeDays >= MIN_BASELINE_DAYS;
        long baselineDays = Math.max(1, baseline.toDays());
        double windowDays = window.toSeconds() / 86_400.0;

        if (!hasBaseline) {
            findings.add(finding(Check.NO_BASELINE, "Not enough history to judge what is normal for this user ("
                            + s.baselineEvents + " events on " + activeDays + " days; needs " + MIN_BASELINE_EVENTS
                            + " on " + MIN_BASELINE_DAYS + "), so no checks ran.",
                    Map.of("baselineEvents", s.baselineEvents, "activeDays", activeDays)));
        } else {
            novelty(findings, Check.NEW_SOURCE_IP, "source IP", s.novelty.get("ip"), baselineDays, STABLE_MAX_VALUES);
            novelty(findings, Check.NEW_HOST, "host", s.novelty.get("host"), baselineDays, STABLE_MAX_VALUES);
            novelty(findings, Check.NEW_EVENT_TYPE, "event type", s.novelty.get("type"), baselineDays, Integer.MAX_VALUE);
            rareHours(findings, s);
            spike(findings, Check.VOLUME_SPIKE, "events", s.windowEvents, windowDays, s, 0, baselineDays, 1);
            spike(findings, Check.FAILURE_SPIKE, "failures", s.windowFailures, windowDays, s, 1, baselineDays, MIN_FAILURES);
        }
        int score = Math.min(100, findings.stream().mapToInt(Finding::weight).sum());
        return new UserRisk(user, score, s.windowEvents, s.baselineEvents, activeDays, findings);
    }

    /**
     * Something new only means something if the user's history was stable: a user who used one IP for a
     * month and appears from another is worth a look; one who used 2,000 (DHCP, VPN, mobile) is not.
     */
    private static void novelty(List<Finding> findings, Check check, String noun, Novelty n, long baselineDays, int stableMax) {
        if (n == null || n.newCount() == 0 || n.baselineDistinct() > stableMax) {
            return;
        }
        List<String> values = n.newValues();
        String usual = stableMax == Integer.MAX_VALUE ? "" : "; this user used only " + n.baselineDistinct() + " " + noun
                + (n.baselineDistinct() == 1 ? "" : "s") + " in that time";
        findings.add(finding(check, (n.newCount() == 1 ? "First " + noun + " " + values.getFirst()
                        : n.newCount() + " " + noun + "s not seen before, e.g. " + String.join(", ", values.subList(0, Math.min(3, values.size()))))
                        + " (" + n.newEvents() + " events in the window; none in the previous " + baselineDays + " days" + usual + ")",
                Map.of("values", values, "count", n.newCount(), "windowEvents", n.newEvents(), "baselineDistinct", n.baselineDistinct())));
    }

    private static void rareHours(List<Finding> findings, Stats s) {
        List<Integer> hours = new ArrayList<>();
        long events = 0;
        for (int h = 0; h < 24; h++) {
            double share = (double) s.baselineHours[h] / s.baselineEvents;
            if (s.windowHours[h] > 0 && share < RARE_HOUR_SHARE) {
                hours.add(h);
                events += s.windowHours[h];
            }
        }
        if (events < MIN_RARE_HOUR_EVENTS) {
            return;
        }
        findings.add(finding(Check.RARE_HOURS, events + " events at " + hours.stream().map(h -> String.format("%02d:00", h)).toList()
                        + " UTC, hours that held under " + Math.round(RARE_HOUR_SHARE * 100) + "% of this user's past activity",
                Map.of("hoursUtc", hours, "windowEvents", events)));
    }

    /**
     * Daily mean and standard deviation over every baseline day, counting inactive days as 0. The spread
     * has a floor of max(1, √mean): counts vary by about √mean by chance alone (Poisson), so a perfectly
     * regular history of 10 a day doesn't make 13 a "spike" (z = 0.9 with the floor, 3 without).
     */
    private static void spike(List<Finding> findings, Check check, String noun, long windowCount, double windowDays,
                              Stats s, int index, long baselineDays, long minimum) {
        if (windowCount < minimum) {
            return;
        }
        double sum = 0;
        double sumSq = 0;
        for (long[] c : s.days.values()) {
            sum += c[index];
            sumSq += (double) c[index] * c[index];
        }
        double mean = sum / baselineDays;
        double sd = Math.sqrt(Math.max(0, sumSq / baselineDays - mean * mean));
        double floor = Math.max(1, Math.sqrt(mean));
        double perDay = windowCount / Math.max(windowDays, 1.0 / 24);
        double z = (perDay - mean) / Math.max(sd, floor);
        if (z < Z_THRESHOLD) {
            return;
        }
        findings.add(finding(check, String.format("%d %s in the window (%.0f per day) against a usual %.1f ± %.1f per day: z = %.1f",
                        windowCount, noun, perDay, mean, sd, z),
                Map.of("window", windowCount, "perDay", round(perDay), "baselineMean", round(mean), "baselineSd", round(sd), "z", round(z))));
    }

    private static Finding finding(Check check, String summary, Map<String, Object> evidence) {
        return new Finding(check, check.weight, summary, evidence);
    }

    private static double round(double v) {
        return Math.round(v * 10) / 10.0;
    }

    private static Timestamp ts(Instant i) {
        return Timestamp.from(i);
    }
}
