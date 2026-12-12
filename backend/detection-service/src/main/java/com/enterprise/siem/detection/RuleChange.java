package com.enterprise.siem.detection;

import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.MessageContract;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@JsonIgnoreProperties(ignoreUnknown = true)
public record RuleChange(
        @JsonProperty("ruleId") String ruleId,
        @JsonProperty("action") RuleChangeAction action,
        @JsonProperty("severity") EventSeverity severity,
        @JsonProperty("actor") String actor,
        @JsonProperty("changedAt") Instant changedAt,
        @JsonProperty("resultingVersion") Integer resultingVersion,
        @JsonProperty("changeId") String changeId,
        @JsonProperty("schemaVersion") Integer schemaVersion
) implements MessageContract {
    /** v1: the original fields (records from before versioning carry no version and read as 1). */
    public static final int CURRENT_SCHEMA_VERSION = 1;

    /**
     * Records written before changeId existed get a stable ID derived from their content, so replaying
     * them twice is still recognised as the same change.
     */
    @JsonCreator
    public RuleChange {
        schemaVersion = schemaVersion == null ? 1 : schemaVersion;
        if (changeId == null || changeId.isBlank()) {
            changeId = com.enterprise.siem.common.ids.DeterministicIds.of("siem-rule-change", ruleId,
                    String.valueOf(action), String.valueOf(severity), actor, String.valueOf(changedAt));
        }
    }

    public RuleChange(String ruleId, RuleChangeAction action, EventSeverity severity, String actor, Instant changedAt) {
        this(ruleId, action, severity, actor, changedAt, null, java.util.UUID.randomUUID().toString(), CURRENT_SCHEMA_VERSION);
    }

    public RuleChange(String ruleId, RuleChangeAction action, EventSeverity severity) {
        this(ruleId, action, severity, null, null, null, java.util.UUID.randomUUID().toString(), CURRENT_SCHEMA_VERSION);
    }

    RuleChange withVersion(int version) {
        return new RuleChange(ruleId, action, severity, actor, changedAt, version, changeId, schemaVersion);
    }

    @Override
    @JsonIgnore
    public int latestSchemaVersion() {
        return CURRENT_SCHEMA_VERSION;
    }

    /** What replay relies on: the rule, the action, and a severity when the action sets one. */
    @Override
    @JsonIgnore
    public List<String> contractViolations() {
        List<String> problems = new ArrayList<>(MessageContract.missing("ruleId", ruleId, "action", action));
        if (action == RuleChangeAction.SET_SEVERITY && severity == null) {
            problems.add("severity is required for SET_SEVERITY");
        }
        return problems;
    }
}
