package com.enterprise.siem.detection;

import com.enterprise.siem.common.model.SecurityEvent;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.List;

/**
 * One event that matched one stateful (THRESHOLD or SEQUENCE) rule: the {@code siem.detection.hits}
 * contract between the two detection stages (ADR-007).
 *
 * <p>Stage 1 (stateless, any instance) produces it, keyed by {@link #key()}. Kafka sends every record
 * with the same key to the same partition, and a partition to one instance, so stage 2 sees every hit
 * for a correlation group in one place, however many instances run.
 *
 * @param ruleVersion   version of the rule when stage 1 evaluated it; a newer version resets the group
 * @param groupKey      e.g. {@code sourceIp=203.0.113.7}
 * @param step          sequence step index (0 for THRESHOLD)
 * @param distinctValue value counted by distinct-count thresholds, else null
 * @param amount        value summed by sum thresholds, else 1
 * @param matched       human-readable conditions that matched (alert evidence)
 * @param event         the triggering event; the alert is built from it
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record CorrelationHit(
        String ruleId,
        int ruleVersion,
        String groupKey,
        int step,
        String distinctValue,
        long amount,
        List<String> matched,
        SecurityEvent event,
        Integer schemaVersion
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;

    public CorrelationHit {
        matched = matched == null ? List.of() : List.copyOf(matched);
        schemaVersion = schemaVersion == null ? CURRENT_SCHEMA_VERSION : schemaVersion;
    }

    public CorrelationHit(String ruleId, int ruleVersion, String groupKey, int step, String distinctValue,
                          long amount, List<String> matched, SecurityEvent event) {
        this(ruleId, ruleVersion, groupKey, step, distinctValue, amount, matched, event, CURRENT_SCHEMA_VERSION);
    }

    /** Kafka key and state-store key: one correlation group of one rule. */
    public String key() {
        return key(ruleId, groupKey);
    }

    static String key(String ruleId, String groupKey) {
        return ruleId + "|" + groupKey;
    }
}
