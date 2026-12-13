package com.enterprise.siem.detection;

import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.MitreTechnique;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * ATT&CK coverage of the detection rules (V3 Phase 5): for every tactic of the Enterprise matrix, each
 * technique and the rules that map to it or to one of its sub-techniques. Disabled rules are listed but
 * do not make a technique "active". Mappings that don't match the catalog are reported, not hidden.
 * Fired-alert counts per technique come from alert-service ({@code GET /api/alerts/mitre}).
 */
@RestController
public class MitreCoverageController {
    private final AttackCatalog catalog;
    private final DetectionRuleRepository rules;

    public MitreCoverageController(AttackCatalog catalog, DetectionRuleRepository rules) {
        this.catalog = catalog;
        this.rules = rules;
    }

    public record RuleRef(String id, String name, boolean enabled, EventSeverity severity, String techniqueId) {
    }

    public record TechniqueCoverage(String id, String name, String url, int subtechniques, List<RuleRef> rules,
                                    boolean active) {
    }

    public record TacticCoverage(String id, String name, int techniques, int covered, int active,
                                 List<TechniqueCoverage> items) {
    }

    public record MappingProblem(String ruleId, String tactic, String techniqueId, String problem) {
    }

    public record Totals(int cells, int covered, int active, int rules, List<String> rulesWithoutMapping) {
    }

    public record Coverage(String attackVersion, String copyright, List<TacticCoverage> tactics, Totals totals,
                           List<MappingProblem> problems) {
    }

    @GetMapping("/api/detection/mitre/coverage")
    public Coverage coverage() {
        // (tactic id, parent technique id) -> rules mapping the technique or one of its sub-techniques there
        Map<String, List<RuleRef>> byCell = new LinkedHashMap<>();
        List<MappingProblem> problems = new ArrayList<>();
        List<String> unmapped = new ArrayList<>();
        List<DetectionRule> all = rules.all();
        for (DetectionRule rule : all) {
            if (rule.mitre() == null || rule.mitre().isEmpty()) {
                unmapped.add(rule.id());
                continue;
            }
            for (MitreTechnique m : rule.mitre()) {
                var problem = catalog.problem(m);
                if (problem.isPresent()) {
                    problems.add(new MappingProblem(rule.id(), m.tactic(), m.techniqueId(), problem.get()));
                    continue;
                }
                String tacticId = catalog.tacticByName(m.tactic()).orElseThrow().id();
                String parent = catalog.technique(m.techniqueId()).orElseThrow().parentId();
                byCell.computeIfAbsent(tacticId + "|" + parent, k -> new ArrayList<>())
                        .add(new RuleRef(rule.id(), rule.name(), rule.enabled(), rule.severity(), m.techniqueId()));
            }
        }

        Map<String, Integer> subCounts = new LinkedHashMap<>();
        catalog.techniques().stream().filter(AttackCatalog.Technique::isSubtechnique)
                .forEach(t -> subCounts.merge(t.parentId(), 1, Integer::sum));

        List<TacticCoverage> tactics = new ArrayList<>();
        int cells = 0, covered = 0, active = 0;
        for (AttackCatalog.Tactic tactic : catalog.tactics()) {
            List<TechniqueCoverage> items = new ArrayList<>();
            int tacticCovered = 0, tacticActive = 0;
            for (AttackCatalog.Technique t : catalog.techniques()) {
                if (t.isSubtechnique() || !t.tactics().contains(tactic.id())) {
                    continue;
                }
                List<RuleRef> refs = byCell.getOrDefault(tactic.id() + "|" + t.id(), List.of());
                boolean isActive = refs.stream().anyMatch(RuleRef::enabled);
                tacticCovered += refs.isEmpty() ? 0 : 1;
                tacticActive += isActive ? 1 : 0;
                items.add(new TechniqueCoverage(t.id(), t.name(), new MitreTechnique(tactic.name(), t.id(), t.name()).url(),
                        subCounts.getOrDefault(t.id(), 0), refs, isActive));
            }
            tactics.add(new TacticCoverage(tactic.id(), tactic.name(), items.size(), tacticCovered, tacticActive, items));
            cells += items.size();
            covered += tacticCovered;
            active += tacticActive;
        }
        int mappedRules = new TreeSet<>(byCell.values().stream().flatMap(List::stream).map(RuleRef::id).toList()).size();
        return new Coverage(catalog.attackVersion(), catalog.copyright(), tactics,
                new Totals(cells, covered, active, mappedRules, unmapped), problems);
    }
}
