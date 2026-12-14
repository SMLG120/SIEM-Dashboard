package com.enterprise.siem.detection;

import com.enterprise.siem.common.model.MitreTechnique;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;

class MitreCoverageTest {
    private final ObjectMapper json = new ObjectMapper();
    private final AttackCatalog catalog = new AttackCatalog(json);
    private final DetectionRuleRepository rules = new DetectionRuleRepository(json);
    private final MitreCoverageController controller = new MitreCoverageController(catalog, rules);

    /** Guards the packaged rules against ATT&CK drift: regenerating the catalog for a new version fails this. */
    @Test
    void everyPackagedRuleMappingIsACurrentTechniqueUnderItsTactic() {
        assertThat(controller.coverage().problems()).isEmpty();
    }

    @Test
    void catalogIsTheFullEnterpriseMatrix() {
        assertThat(catalog.attackVersion()).isEqualTo("20.1");
        assertThat(catalog.tactics()).extracting(AttackCatalog.Tactic::name)
                .startsWith("Reconnaissance", "Resource Development", "Initial Access").endsWith("Impact");
        assertThat(catalog.techniques()).hasSizeGreaterThan(600);
    }

    @Test
    void staleMappingsAreExplained() {
        // Both were in the packaged rules until ATT&CK v20 (found by this check in Phase 5).
        assertThat(catalog.problem(new MitreTechnique("Defense Impairment", "T1070.001", "Clear Windows Event Logs")))
                .hasValueSatisfying(p -> assertThat(p).contains("not an active technique"));
        assertThat(catalog.problem(new MitreTechnique("Defense Evasion", "T1027", "Obfuscated Files or Information")))
                .hasValueSatisfying(p -> assertThat(p).contains("not a tactic"));
        assertThat(catalog.problem(new MitreTechnique("Impact", "T1110", "Brute Force")))
                .hasValueSatisfying(p -> assertThat(p).contains("not under Impact"));
    }

    @Test
    void subTechniqueRulesRollUpToTheirParentCellAndDisabledRulesAreNotActive() {
        var credentialAccess = controller.coverage().tactics().stream()
                .filter(t -> t.name().equals("Credential Access")).findFirst().orElseThrow();
        var bruteForce = credentialAccess.items().stream().filter(t -> t.id().equals("T1110")).findFirst().orElseThrow();
        assertThat(bruteForce.rules()).extracting(MitreCoverageController.RuleRef::id)
                .contains("SIEM-1002", "SIEM-1008", "SIEM-1009"); // SIEM-1008 maps T1110.001
        assertThat(bruteForce.active()).isTrue();
        assertThat(bruteForce.subtechniques()).isPositive();

        rules.apply(new RuleChange("SIEM-1002", RuleChangeAction.DISABLE, null));
        rules.apply(new RuleChange("SIEM-1008", RuleChangeAction.DISABLE, null));
        rules.apply(new RuleChange("SIEM-1009", RuleChangeAction.DISABLE, null));
        var after = controller.coverage().tactics().stream().filter(t -> t.name().equals("Credential Access"))
                .findFirst().orElseThrow().items().stream().filter(t -> t.id().equals("T1110")).findFirst().orElseThrow();
        assertThat(after.rules()).hasSize(bruteForce.rules().size());
        assertThat(after.active()).isFalse();
    }

    @Test
    void totalsAddUp() {
        var coverage = controller.coverage();
        assertThat(coverage.totals().covered()).isEqualTo(coverage.tactics().stream().mapToInt(MitreCoverageController.TacticCoverage::covered).sum());
        assertThat(coverage.totals().rulesWithoutMapping()).containsExactly("SIEM-1006");
        assertThat(coverage.totals().active()).isLessThanOrEqualTo(coverage.totals().covered());
    }
}
