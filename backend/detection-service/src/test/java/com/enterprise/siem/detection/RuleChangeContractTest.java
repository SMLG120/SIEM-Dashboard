package com.enterprise.siem.detection;

import com.enterprise.siem.common.model.EventSeverity;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

/** ADR-010: the siem.rules envelope carries a version and states what replay needs. */
class RuleChangeContractTest {
    private final JsonMapper json = JsonMapper.builder().findAndAddModules().build();

    @Test
    void severityChangeWithoutASeverityBreaksTheContract() {
        assertThat(new RuleChange("SIEM-1001", RuleChangeAction.SET_SEVERITY, null).contractViolations())
                .containsExactly("severity is required for SET_SEVERITY");
        assertThat(new RuleChange("SIEM-1001", RuleChangeAction.SET_SEVERITY, EventSeverity.HIGH).contractViolations())
                .isEmpty();
        assertThat(new RuleChange(null, null, null).contractViolations())
                .containsExactly("ruleId is required", "action is required");
    }

    @Test
    void recordsFromBeforeVersioningReadAsVersionOne() {
        RuleChange legacy = json.readValue("{\"ruleId\":\"SIEM-1001\",\"action\":\"DISABLE\"}", RuleChange.class);
        assertThat(legacy.schemaVersion()).isEqualTo(1);
    }

    @Test
    void versionIsWrittenButContractHelpersAreNot() {
        String written = json.writeValueAsString(new RuleChange("SIEM-1001", RuleChangeAction.ENABLE, null));
        assertThat(written).contains("\"schemaVersion\":1")
                .doesNotContain("contractViolations").doesNotContain("latestSchemaVersion");
    }
}
