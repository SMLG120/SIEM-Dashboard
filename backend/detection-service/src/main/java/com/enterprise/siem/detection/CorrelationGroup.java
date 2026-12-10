package com.enterprise.siem.detection;

import com.enterprise.siem.common.model.SecurityEvent;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Correlation state for one (rule, group key): the hits inside the rule's window plus suppression.
 *
 * <p>Plain data, serialisable to JSON, so the same object lives in a {@code HashMap} (single-process
 * evaluation, rule tests) or in the Kafka Streams state store whose changelog topic restores it after
 * a restart or rebalance (ADR-007). Not thread-safe: callers serialise access per group.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public final class CorrelationGroup {
    /** Hard cap per group, so one noisy key can't grow without bound. */
    static final int MAX_EVENTS_PER_GROUP = 1_000;

    /**
     * @param event kept only for the final step of a sequence: that event becomes the alert's trigger
     *              even if it was consumed before the earlier steps (events can arrive out of order).
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Hit(Instant at, String eventId, int step, String distinctValue, long amount,
                      List<String> matched, SecurityEvent event) {
        public Hit {
            matched = matched == null ? List.of() : List.copyOf(matched);
        }
    }

    static final Comparator<Hit> BY_EVENT_TIME = Comparator.comparing(Hit::at);

    private final Deque<Hit> hits;
    private final Set<String> eventIds = new HashSet<>();
    private Instant suppressedUntil;
    private Instant newest;
    private String lastTriggerId;
    private int ruleVersion;

    public CorrelationGroup() {
        this(List.of(), null, null, null, 0);
    }

    @JsonCreator
    public CorrelationGroup(@JsonProperty("hits") List<Hit> hits,
                            @JsonProperty("suppressedUntil") Instant suppressedUntil,
                            @JsonProperty("newest") Instant newest,
                            @JsonProperty("lastTriggerId") String lastTriggerId,
                            @JsonProperty("ruleVersion") Integer ruleVersion) {
        this.hits = new ArrayDeque<>(hits == null ? List.of() : hits);
        this.hits.forEach(hit -> eventIds.add(hit.eventId()));
        this.suppressedUntil = suppressedUntil;
        this.newest = newest;
        this.lastTriggerId = lastTriggerId;
        this.ruleVersion = ruleVersion == null ? 0 : ruleVersion;
    }

    @JsonProperty("hits")
    public List<Hit> hits() {
        return List.copyOf(hits);
    }

    @JsonProperty("suppressedUntil")
    public Instant suppressedUntil() {
        return suppressedUntil;
    }

    @JsonProperty("newest")
    public Instant newest() {
        return newest;
    }

    @JsonProperty("lastTriggerId")
    public String lastTriggerId() {
        return lastTriggerId;
    }

    @JsonProperty("ruleVersion")
    public int ruleVersion() {
        return ruleVersion;
    }

    /**
     * Starts over when the rule changed (a new version), so stale state can't fire under new logic or
     * after a disable/enable. Hits from an older version (an instance that hasn't seen the change yet)
     * are still counted rather than dropped.
     */
    void adoptRuleVersion(int version) {
        if (version > ruleVersion) {
            if (ruleVersion != 0) {
                hits.clear();
                eventIds.clear();
                suppressedUntil = null;
                newest = null;
                lastTriggerId = null;
            }
            ruleVersion = version;
        }
    }

    boolean contains(String eventId) {
        return eventIds.contains(eventId);
    }

    @JsonIgnore
    boolean isEmpty() {
        return hits.isEmpty();
    }

    int size() {
        return hits.size();
    }

    Deque<Hit> liveHits() {
        return hits;
    }

    void add(Hit hit) {
        hits.addLast(hit);
        eventIds.add(hit.eventId());
        if (newest == null || hit.at().isAfter(newest)) {
            newest = hit.at();
        }
        while (hits.size() > MAX_EVENTS_PER_GROUP) {
            eventIds.remove(hits.removeFirst().eventId());
        }
    }

    /**
     * Keeps only hits within {@code windowSeconds} of the newest event time seen. Measured from the
     * newest (not the current) event so a late, old event can't stretch the window.
     */
    void evictOutsideWindow(int windowSeconds) {
        Instant cutoff = newest.minusSeconds(windowSeconds);
        hits.removeIf(hit -> {
            boolean old = hit.at().isBefore(cutoff);
            if (old) {
                eventIds.remove(hit.eventId());
            }
            return old;
        });
    }

    boolean suppressedAt(Instant eventTime) {
        return suppressedUntil != null && eventTime.isBefore(suppressedUntil);
    }

    void suppressUntil(Instant until) {
        suppressedUntil = until;
    }

    void markTriggered(String eventId) {
        lastTriggerId = eventId;
    }

    Instant earliest() {
        return hits.stream().map(Hit::at).min(Comparator.naturalOrder()).orElse(newest);
    }

    /**
     * True once nothing in this group can influence a future alert: every hit is older than the window
     * and any suppression has ended, both by more than {@code grace} (allowance for late events).
     */
    boolean expired(Instant now, int windowSeconds, java.time.Duration grace) {
        Instant horizon = now.minus(grace);
        boolean hitsGone = newest == null || newest.plusSeconds(windowSeconds).isBefore(horizon);
        boolean suppressionOver = suppressedUntil == null || suppressedUntil.isBefore(horizon);
        return hitsGone && suppressionOver;
    }
}
