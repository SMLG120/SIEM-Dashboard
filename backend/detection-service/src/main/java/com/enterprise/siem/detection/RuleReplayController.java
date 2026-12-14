package com.enterprise.siem.detection;

import com.enterprise.siem.common.model.SecurityEvent;
import com.enterprise.siem.common.model.SiemAlert;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Rule playground replay (Phase 5): runs a packaged or draft rule over a block of historical events
 * in an isolated engine, in event-time order, and optionally diffs a draft against the live version.
 *
 * <p>The caller supplies the events (the console pages them from {@code GET /api/events} with the
 * analyst's own token). Detection has no event store of its own, and fetching server-side would add a
 * service-to-service dependency, which is a separate decision.
 *
 * <p>Faithful to live detection: windows and suppression use event time. Nothing is published or stored.
 *
 * <p>In a comparison, two alerts are "the same" when they have the same group and the same first event
 * in their evidence, i.e. they describe the same burst. Alert IDs would not do: a draft that lowers a
 * threshold from 5 to 3 fires on the 3rd event of the burst instead of the 5th, so its ID differs.
 */
@RestController
@RequestMapping("/api/rules/replay")
public class RuleReplayController {
    static final int MAX_EVENTS = 5_000;
    static final int MAX_ALERTS_RETURNED = 500;

    private final DetectionRuleRepository rules;

    public RuleReplayController(DetectionRuleRepository rules) {
        this.rules = rules;
    }

    @PostMapping
    public ReplayResult replay(@RequestBody ReplayRequest request) {
        DetectionRule candidate = RuleTestController.resolve(rules, request.ruleId(), request.rule());
        if (request.events() == null || request.events().isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "events are required");
        }
        if (request.events().size() > MAX_EVENTS) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "At most " + MAX_EVENTS + " events per replay");
        }
        List<SecurityEvent> events = new ArrayList<>(RuleTestController.normalize(request.events(), "replay"));
        events.sort(Comparator.comparing(SecurityEvent::timestamp).thenComparing(SecurityEvent::id));

        Run draft = run(candidate, events);
        Comparison comparison = null;
        if (request.rule() != null && request.compareWithLive()) {
            Optional<DetectionRule> live = rules.byId(candidate.id());
            if (live.isPresent()) {
                Run current = run(live.get(), events);
                Set<String> draftIds = draft.alerts.stream().map(Fired::matchKey).collect(Collectors.toSet());
                Set<String> liveIds = current.alerts.stream().map(Fired::matchKey).collect(Collectors.toSet());
                comparison = new Comparison(live.get().version(), live.get().enabled(), current.alerts.size(),
                        current.matched,
                        draft.alerts.stream().filter(f -> !liveIds.contains(f.matchKey())).map(f -> f.alert().id()).limit(MAX_ALERTS_RETURNED).toList(),
                        current.alerts.stream().filter(f -> !draftIds.contains(f.matchKey())).limit(MAX_ALERTS_RETURNED).toList(),
                        draftIds.stream().filter(liveIds::contains).count());
            }
        }
        return new ReplayResult(candidate.id(), candidate.version(), candidate.type(), events.size(),
                events.getFirst().timestamp(), events.getLast().timestamp(), draft.matched, draft.alerts.size(),
                draft.alerts.size() > MAX_ALERTS_RETURNED,
                draft.alerts.stream().limit(MAX_ALERTS_RETURNED).toList(), topGroups(draft.alerts), comparison);
    }

    private record Run(List<Fired> alerts, long matched) {
    }

    private static Run run(DetectionRule rule, List<SecurityEvent> sortedEvents) {
        DetectionEngine sandbox = new DetectionEngine();
        DetectionRule enabled = rule.enabled() ? rule : rule.withEnabled(true);
        List<Fired> fired = new ArrayList<>();
        long matched = 0;
        for (SecurityEvent event : sortedEvents) {
            if (matchesAnyCondition(rule, event)) {
                matched++;
            }
            for (SiemAlert alert : sandbox.evaluate(event, enabled)) {
                fired.add(new Fired(alert, event.timestamp(), event.id()));
            }
        }
        return new Run(fired, matched);
    }

    /** Events that pass the rule's filter (any step, for a sequence): how much a threshold has to work with. */
    static boolean matchesAnyCondition(DetectionRule rule, SecurityEvent event) {
        if (rule.type() == RuleType.SEQUENCE && rule.sequence() != null && !rule.sequence().steps().isEmpty()) {
            return rule.sequence().steps().stream()
                    .anyMatch(step -> step.condition() != null && ConditionMatcher.match(step.condition(), event).isPresent());
        }
        return ConditionMatcher.match(rule.condition(), event).isPresent();
    }

    /** Which groups (IP, user...) produced the most alerts: the usual false-positive suspects. */
    private static List<GroupCount> topGroups(List<Fired> fired) {
        Map<String, Long> counts = new LinkedHashMap<>();
        for (Fired f : fired) {
            String key = f.alert().evidence() != null && f.alert().evidence().groupKey() != null
                    ? f.alert().evidence().groupKey()
                    : Optional.ofNullable(f.alert().sourceIp()).orElse("(none)");
            counts.merge(key, 1L, Long::sum);
        }
        return counts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(10).map(e -> new GroupCount(e.getKey(), e.getValue())).toList();
    }

    public record ReplayRequest(String ruleId, DetectionRule rule, List<SecurityEvent> events, boolean compareWithLive) {
    }

    /** One alert the replay produced, with the event time it would have fired at. */
    public record Fired(SiemAlert alert, Instant firedAt, String triggerEventId) {
        /** Identity of the burst this alert describes (see the class comment). */
        String matchKey() {
            var evidence = alert.evidence();
            String group = evidence == null || evidence.groupKey() == null ? "" : evidence.groupKey();
            String first = evidence == null || evidence.eventIds() == null || evidence.eventIds().isEmpty()
                    ? triggerEventId : evidence.eventIds().getFirst();
            return group + "|" + first;
        }
    }

    public record GroupCount(String group, long alerts) {
    }

    /**
     * Draft versus the live rule on the same events: alert IDs only the draft raises, alerts only the
     * live rule raises (the ones a change would lose), and how many both raise.
     */
    public record Comparison(int liveVersion, boolean liveEnabled, int liveAlertCount, long liveMatchedEvents,
                             List<String> onlyDraftAlertIds, List<Fired> onlyLiveAlerts, long both) {
    }

    public record ReplayResult(String ruleId, int ruleVersion, RuleType ruleType, int eventsReplayed,
                               Instant from, Instant to, long eventsMatchingCondition, int alertCount,
                               boolean alertsTruncated, List<Fired> alerts, List<GroupCount> topGroups,
                               Comparison comparison) {
    }
}
