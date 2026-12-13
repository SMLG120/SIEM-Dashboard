package com.enterprise.siem.detection;

import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.SecurityEvent;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RuleReplayTest {
    private static final Instant T0 = Instant.parse("2026-12-01T10:00:00Z");
    private final DetectionRuleRepository rules = new DetectionRuleRepository(new ObjectMapper());
    private final RuleReplayController controller = new RuleReplayController(rules);

    /**
     * SIEM-1008 (5 failures per IP in 5 min, 15 min suppression) over history:
     * IP A bursts twice, 20 min apart; IP B fails 3 times; plus unrelated events.
     */
    private List<SecurityEvent> history() {
        List<SecurityEvent> events = new ArrayList<>();
        for (int i = 0; i < 6; i++) events.add(failure("a1-" + i, "203.0.113.1", T0.plusSeconds(10L * i)));
        for (int i = 0; i < 5; i++) events.add(failure("a2-" + i, "203.0.113.1", T0.plusSeconds(1200 + 10L * i)));
        for (int i = 0; i < 3; i++) events.add(failure("b-" + i, "198.51.100.2", T0.plusSeconds(30L * i)));
        for (int i = 0; i < 4; i++) events.add(new SecurityEvent("n-" + i, T0.plusSeconds(5L * i), "LOGIN_SUCCESS",
                EventSeverity.INFO, "AUTH", "203.0.113.1", null, null, null, "alice", null));
        Collections.shuffle(events, new Random(7)); // replay must order by event time itself
        return events;
    }

    private static SecurityEvent failure(String id, String ip, Instant at) {
        return new SecurityEvent(id, at, "LOGIN_FAILURE", EventSeverity.LOW, "AUTH", ip, null, null, null, "alice", null);
    }

    @Test
    void replaysThePackagedRuleInEventTimeOrderWithEventTimeSuppression() {
        var result = controller.replay(new RuleReplayController.ReplayRequest("SIEM-1008", null, history(), false));

        assertThat(result.eventsReplayed()).isEqualTo(18);
        assertThat(result.eventsMatchingCondition()).isEqualTo(14);
        assertThat(result.from()).isEqualTo(T0);
        // A's first burst fires once (6th failure suppressed); 20 min later suppression is over, so it fires again.
        assertThat(result.alerts()).extracting(RuleReplayController.Fired::triggerEventId).containsExactly("a1-4", "a2-4");
        assertThat(result.alerts().getFirst().firedAt()).isEqualTo(T0.plusSeconds(40));
        assertThat(result.topGroups()).singleElement().satisfies(g -> assertThat(g.alerts()).isEqualTo(2));
        assertThat(result.comparison()).isNull();
    }

    @Test
    void draftComparisonMatchesBurstsNotTriggerEvents() {
        DetectionRule live = rules.byId("SIEM-1008").orElseThrow();
        DetectionRule draft = new DetectionRule(live.id(), live.version() + 1, live.name(), live.description(),
                live.severity(), true, live.type(), live.condition(),
                new ThresholdSpec(live.threshold().groupBy(), live.threshold().windowSeconds(), 3, null, null, null, null),
                null, live.suppressionSeconds(), live.mitre(), live.falsePositives(), live.examples());

        var result = controller.replay(new RuleReplayController.ReplayRequest(null, draft, history(), true));

        // Threshold 3: both A bursts fire earlier (3rd failure) and B now fires too.
        assertThat(result.alerts()).extracting(RuleReplayController.Fired::triggerEventId)
                .containsExactlyInAnyOrder("a1-2", "a2-2", "b-2");
        var diff = result.comparison();
        assertThat(diff.liveAlertCount()).isEqualTo(2);
        assertThat(diff.both()).as("A's two bursts are the same alerts, despite different trigger events").isEqualTo(2);
        assertThat(diff.onlyDraftAlertIds()).hasSize(1);
        assertThat(diff.onlyLiveAlerts()).isEmpty();
    }

    @Test
    void stricterDraftShowsWhatTheChangeWouldLose() {
        DetectionRule live = rules.byId("SIEM-1008").orElseThrow();
        DetectionRule draft = new DetectionRule(live.id(), live.version() + 1, live.name(), live.description(),
                live.severity(), true, live.type(), live.condition(),
                new ThresholdSpec(live.threshold().groupBy(), live.threshold().windowSeconds(), 6, null, null, null, null),
                null, live.suppressionSeconds(), live.mitre(), live.falsePositives(), live.examples());

        var diff = controller.replay(new RuleReplayController.ReplayRequest(null, draft, history(), true)).comparison();

        assertThat(diff.both()).isEqualTo(1); // A's 6-failure burst
        assertThat(diff.onlyLiveAlerts()).extracting(RuleReplayController.Fired::triggerEventId).containsExactly("a2-4");
    }

    @Test
    void rejectsMissingAndOversizedInput() {
        assertThatThrownBy(() -> controller.replay(new RuleReplayController.ReplayRequest("SIEM-1008", null, List.of(), false)))
                .isInstanceOf(ResponseStatusException.class).hasMessageContaining("events are required");
        List<SecurityEvent> tooMany = Collections.nCopies(RuleReplayController.MAX_EVENTS + 1, failure("x", "1.1.1.1", T0));
        assertThatThrownBy(() -> controller.replay(new RuleReplayController.ReplayRequest("SIEM-1008", null, tooMany, false)))
                .isInstanceOf(ResponseStatusException.class).hasMessageContaining("At most");
        assertThatThrownBy(() -> controller.replay(new RuleReplayController.ReplayRequest("NOPE", null, history(), false)))
                .isInstanceOf(ResponseStatusException.class).hasMessageContaining("Rule not found");
    }
}
