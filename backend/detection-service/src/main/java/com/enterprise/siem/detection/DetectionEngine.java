package com.enterprise.siem.detection;

import com.enterprise.siem.common.ids.DeterministicIds;
import com.enterprise.siem.common.model.AlertEvidence;
import com.enterprise.siem.common.model.AlertStatus;
import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.SecurityEvent;
import com.enterprise.siem.common.model.SiemAlert;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Rule evaluation, split into two pure steps so it can run distributed (ADR-007):
 * <ol>
 *   <li>{@link #extract}: stateless. Does this event match this THRESHOLD/SEQUENCE rule, and for which
 *   correlation group? Produces a {@link CorrelationHit}.</li>
 *   <li>{@link #correlate}: stateful. Adds a hit to its group's {@link CorrelationGroup} and decides
 *   whether the rule fires. The caller owns where the group lives.</li>
 * </ol>
 * In production the hit crosses Kafka between the two steps (see {@link CorrelationTopology}), keyed
 * by rule and group, so a group's state is always on exactly one instance and survives restarts.
 * {@link #evaluate} runs both steps in-process against an in-memory map: the rule sandbox and tests.
 *
 * <h2>Alert identity (idempotency)</h2>
 * Alert IDs are derived from their inputs, never random:
 * <ul>
 *   <li>SINGLE: {@code (ruleId, eventId)}. A redelivered event yields the same alert ID.</li>
 *   <li>THRESHOLD/SEQUENCE: {@code (ruleId, groupKey, triggeringEventId)}. Events already counted for a
 *   group are ignored, so a redelivered hit can't count twice.</li>
 * </ul>
 * Downstream inserts are {@code ON CONFLICT DO NOTHING}, which turns duplicates into no-ops.
 */
public class DetectionEngine {
    /** In-memory evaluation only: groups kept per rule (least recently updated evicted first). */
    static final int MAX_GROUPS_PER_RULE = 10_000;
    static final int MAX_EVENTS_PER_GROUP = CorrelationGroup.MAX_EVENTS_PER_GROUP;

    private final Clock clock;
    private final Map<String, RuleState> states = new ConcurrentHashMap<>();

    public DetectionEngine() {
        this(Clock.systemUTC());
    }

    public DetectionEngine(Clock clock) {
        this.clock = clock;
    }

    /** Both steps in-process, with state in this engine's memory. */
    public List<SiemAlert> evaluate(SecurityEvent event, DetectionRule rule) {
        if (rule.type() == RuleType.SINGLE) {
            return evaluateSingle(event, rule).map(List::of).orElse(List.of());
        }
        return extract(event, rule)
                .flatMap(hit -> states.computeIfAbsent(rule.id(), ignored -> new RuleState()).apply(hit, rule))
                .map(List::of).orElse(List.of());
    }

    /** SINGLE rules need no state: the alert, if the event matches. */
    public Optional<SiemAlert> evaluateSingle(SecurityEvent event, DetectionRule rule) {
        return ConditionMatcher.match(rule.condition(), event).map(matched -> alert(rule,
                DeterministicIds.of("siem-alert", rule.id(), event.id()),
                event,
                new AlertEvidence(RuleType.SINGLE.name(), matched, List.of(event.id()), 1, null, null,
                        event.timestamp(), event.timestamp())));
    }

    /** Step 1 for THRESHOLD/SEQUENCE rules: empty if the event doesn't match or can't be grouped. */
    public Optional<CorrelationHit> extract(SecurityEvent event, DetectionRule rule) {
        if (event.timestamp() == null) {
            return Optional.empty();
        }
        return switch (rule.type()) {
            case SINGLE -> Optional.empty();
            case THRESHOLD -> {
                ThresholdSpec spec = Objects.requireNonNull(rule.threshold(), "threshold rule without threshold spec");
                Optional<List<String>> matched = ConditionMatcher.match(rule.condition(), event);
                String key = matched.isEmpty() ? null : groupKey(spec.groupBy(), event);
                if (key == null) {
                    yield Optional.empty();
                }
                long amount = spec.sumAttribute() == null ? 1 : parseLong(event.attribute(spec.sumAttribute()));
                String distinct = spec.distinctField() == null ? null : field(spec.distinctField(), event);
                yield Optional.of(new CorrelationHit(rule.id(), rule.version(), key, 0, distinct, amount,
                        matched.get(), event));
            }
            case SEQUENCE -> {
                SequenceSpec spec = Objects.requireNonNull(rule.sequence(), "sequence rule without sequence spec");
                // An event can satisfy at most one step; later steps win so a final step is never swallowed.
                for (int i = spec.steps().size() - 1; i >= 0; i--) {
                    Optional<List<String>> m = ConditionMatcher.match(spec.steps().get(i).condition(), event);
                    if (m.isPresent()) {
                        String key = groupKey(spec.groupBy(), event);
                        yield key == null ? Optional.empty()
                                : Optional.of(new CorrelationHit(rule.id(), rule.version(), key, i, null, 1, m.get(), event));
                    }
                }
                yield Optional.empty();
            }
        };
    }

    /** Step 2: adds the hit to its group (mutating it) and returns the alert if the rule now fires. */
    public Optional<SiemAlert> correlate(CorrelationGroup group, CorrelationHit hit, DetectionRule rule) {
        group.adoptRuleVersion(hit.ruleVersion());
        if (group.contains(hit.event().id())) {
            return Optional.empty(); // redelivery: already counted
        }
        return switch (rule.type()) {
            case SINGLE -> Optional.empty();
            case THRESHOLD -> threshold(group, hit, rule);
            case SEQUENCE -> sequence(group, hit, rule);
        };
    }

    /** Window (seconds) a rule's state must cover; also how long its groups are worth keeping. */
    static int windowSeconds(DetectionRule rule) {
        return switch (rule.type()) {
            case THRESHOLD -> rule.threshold() == null ? 0 : rule.threshold().windowSeconds();
            case SEQUENCE -> rule.sequence() == null ? 0 : rule.sequence().windowSeconds();
            case SINGLE -> 0;
        };
    }

    /** Drops in-memory correlation state for a rule, e.g. after it is disabled. */
    public void reset(String ruleId) {
        states.remove(ruleId);
    }

    int trackedGroups(String ruleId) {
        RuleState state = states.get(ruleId);
        return state == null ? 0 : state.groups.size();
    }

    private SiemAlert alert(DetectionRule rule, String id, SecurityEvent trigger, AlertEvidence evidence) {
        EventSeverity severity = rule.severity() != null ? rule.severity() : trigger.severity();
        String description = rule.description() != null
                ? rule.description() : "Detection rule " + rule.id() + " matched event " + trigger.eventType();
        return new SiemAlert(id, clock.instant(), rule.id(), rule.name(), description, severity,
                trigger.eventType(), trigger.id(), trigger.sourceIp(), trigger.userName(), AlertStatus.OPEN,
                rule.version(), rule.mitre(), evidence, SiemAlert.CURRENT_SCHEMA_VERSION);
    }

    static String groupKey(List<String> fields, SecurityEvent event) {
        if (fields.isEmpty()) {
            return "*";
        }
        StringBuilder key = new StringBuilder();
        for (String field : fields) {
            String value = field(field, event);
            if (value == null || value.isBlank()) {
                return null; // events missing a grouping field can't be correlated
            }
            if (!key.isEmpty()) {
                key.append(", ");
            }
            key.append(field).append('=').append(value);
        }
        return key.toString();
    }

    static String field(String name, SecurityEvent event) {
        return switch (name) {
            case "sourceIp" -> event.sourceIp();
            case "sourceHost" -> event.sourceHost();
            case "destinationIp" -> event.destinationIp();
            case "destinationPort" -> event.destinationPort() == null ? null : event.destinationPort().toString();
            case "userName" -> event.userName() == null ? null : event.userName().toLowerCase();
            case "eventType" -> event.eventType();
            case "category" -> event.category();
            default -> event.attribute(name);
        };
    }

    private Optional<SiemAlert> threshold(CorrelationGroup group, CorrelationHit hit, DetectionRule rule) {
        ThresholdSpec spec = Objects.requireNonNull(rule.threshold(), "threshold rule without threshold spec");
        SecurityEvent event = hit.event();
        group.add(new CorrelationGroup.Hit(event.timestamp(), event.id(), 0, hit.distinctValue(), hit.amount(),
                hit.matched(), null));
        group.evictOutsideWindow(spec.windowSeconds());
        if (!group.contains(event.id())) {
            return Optional.empty(); // arrived too late: older than the window
        }
        if (group.suppressedAt(event.timestamp())) {
            return Optional.empty();
        }

        Deque<CorrelationGroup.Hit> hits = group.liveHits();
        String measure;
        if (spec.sumAttribute() != null) {
            long sum = hits.stream().mapToLong(CorrelationGroup.Hit::amount).sum();
            if (sum < nz(spec.minimum())) {
                return Optional.empty();
            }
            measure = "sum(" + spec.sumAttribute() + ") = " + sum + " >= " + spec.minimum();
        } else if (spec.distinctField() != null) {
            long distinctCount = hits.stream().map(CorrelationGroup.Hit::distinctValue).filter(Objects::nonNull)
                    .distinct().count();
            if (distinctCount < nz(spec.minimum())) {
                return Optional.empty();
            }
            measure = "distinct(" + spec.distinctField() + ") = " + distinctCount + " >= " + spec.minimum();
        } else {
            int required = spec.count() == null ? 1 : spec.count();
            if (hits.size() < required) {
                return Optional.empty();
            }
            measure = "count = " + hits.size() + " >= " + required;
        }

        List<String> conditions = new ArrayList<>(hit.matched());
        conditions.add(measure + " within " + spec.windowSeconds() + "s by " + hit.groupKey());

        if (spec.maxJitterRatio() != null) {
            Optional<Double> jitter = jitterRatio(hits);
            if (jitter.isEmpty() || jitter.get() > spec.maxJitterRatio()) {
                return Optional.empty();
            }
            conditions.add(String.format("interval jitter %.3f <= %.3f (periodic)", jitter.get(), spec.maxJitterRatio()));
        }

        return Optional.of(fire(rule, hit.groupKey(), event, group, conditions, spec.windowSeconds()));
    }

    private Optional<SiemAlert> sequence(CorrelationGroup group, CorrelationHit hit, DetectionRule rule) {
        SequenceSpec spec = Objects.requireNonNull(rule.sequence(), "sequence rule without sequence spec");
        if (spec.steps().isEmpty()) {
            return Optional.empty();
        }
        SecurityEvent event = hit.event();
        int last = spec.steps().size() - 1;
        group.add(new CorrelationGroup.Hit(event.timestamp(), event.id(), hit.step(), null, 1, hit.matched(),
                hit.step() == last ? event : null));
        group.evictOutsideWindow(spec.windowSeconds());

        // Walk hits in event-time order (arrival order can differ across partitions) and require
        // each step's count before advancing. Re-checked on every step, so a final step consumed
        // before the earlier ones still completes the sequence once they arrive.
        List<CorrelationGroup.Hit> ordered = new ArrayList<>(group.liveHits());
        ordered.sort(CorrelationGroup.BY_EVENT_TIME);
        int current = 0;
        int seen = 0;
        CorrelationGroup.Hit trigger = null;
        for (CorrelationGroup.Hit h : ordered) {
            if (h.step() == current) {
                seen++;
                if (seen >= spec.steps().get(current).requiredCount()) {
                    if (current == last) {
                        trigger = h;
                        break;
                    }
                    current++;
                    seen = 0;
                }
            }
        }
        if (trigger == null || trigger.event() == null
                || group.suppressedAt(trigger.at())
                || trigger.eventId().equals(group.lastTriggerId())) {
            return Optional.empty();
        }
        group.markTriggered(trigger.eventId());
        List<String> conditions = new ArrayList<>();
        for (SequenceSpec.Step s : spec.steps()) {
            conditions.add("step '" + s.name() + "' x" + s.requiredCount());
        }
        conditions.addAll(trigger.matched());
        conditions.add("in order within " + spec.windowSeconds() + "s by " + hit.groupKey());
        return Optional.of(fire(rule, hit.groupKey(), trigger.event(), group, conditions, spec.windowSeconds()));
    }

    private SiemAlert fire(DetectionRule rule, String key, SecurityEvent trigger, CorrelationGroup group,
                           List<String> conditions, int window) {
        group.suppressUntil(trigger.timestamp().plusSeconds(rule.effectiveSuppressionSeconds()));
        List<String> ids = group.liveHits().stream().sorted(CorrelationGroup.BY_EVENT_TIME)
                .map(CorrelationGroup.Hit::eventId).limit(AlertEvidence.MAX_EVENT_IDS).toList();
        AlertEvidence evidence = new AlertEvidence(rule.type().name(), conditions, ids, group.size(), key,
                window, group.earliest(), trigger.timestamp());
        return alert(rule, DeterministicIds.of("siem-alert", rule.id(), key, trigger.id()), trigger, evidence);
    }

    /** In-memory groups of one rule, for {@link #evaluate}. */
    private final class RuleState {
        /** Access-ordered so the least recently updated group is evicted first. */
        private final LinkedHashMap<String, CorrelationGroup> groups = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, CorrelationGroup> eldest) {
                return size() > MAX_GROUPS_PER_RULE;
            }
        };

        synchronized Optional<SiemAlert> apply(CorrelationHit hit, DetectionRule rule) {
            return correlate(groups.computeIfAbsent(hit.groupKey(), ignored -> new CorrelationGroup()), hit, rule);
        }
    }

    /** Coefficient of variation of inter-arrival gaps; needs at least 3 events (2 gaps). */
    static Optional<Double> jitterRatio(Deque<CorrelationGroup.Hit> hits) {
        if (hits.size() < 3) {
            return Optional.empty();
        }
        // Sort by event time: events can arrive slightly out of order.
        List<Instant> times = hits.stream().map(CorrelationGroup.Hit::at).sorted().toList();
        List<Long> gaps = new ArrayList<>();
        for (int i = 1; i < times.size(); i++) {
            gaps.add(Duration.between(times.get(i - 1), times.get(i)).toMillis());
        }
        double mean = gaps.stream().mapToLong(Long::longValue).average().orElse(0);
        if (mean <= 0) {
            return Optional.empty();
        }
        double variance = gaps.stream().mapToDouble(g -> (g - mean) * (g - mean)).sum() / gaps.size();
        return Optional.of(Math.sqrt(variance) / mean);
    }

    private static long parseLong(String value) {
        if (value == null) {
            return 0;
        }
        try {
            return Math.max(0, Long.parseLong(value.trim()));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static long nz(Long value) {
        return value == null ? 1 : value;
    }
}
