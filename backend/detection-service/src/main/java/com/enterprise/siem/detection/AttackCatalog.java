package com.enterprise.siem.detection;

import com.enterprise.siem.common.model.MitreTechnique;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The MITRE ATT&CK Enterprise catalog (tactics in matrix order, active techniques and sub-techniques),
 * generated from MITRE's official data by {@code scripts/generate-attack-catalog.py} at a pinned version.
 * Used to draw the coverage matrix and to check that every rule's mapping is a real, current technique
 * under the tactic it claims (V3 Phase 5).
 */
@Component
public class AttackCatalog {
    public record Tactic(String id, String name, String shortName) {
    }

    public record Technique(String id, String name, List<String> tactics) {
        public boolean isSubtechnique() {
            return id.contains(".");
        }

        public String parentId() {
            return isSubtechnique() ? id.substring(0, id.indexOf('.')) : id;
        }
    }

    record Catalog(String attackVersion, String source, String copyright, List<Tactic> tactics, List<Technique> techniques) {
    }

    private final Catalog catalog;
    private final Map<String, Technique> techniques = new LinkedHashMap<>();
    private final Map<String, Tactic> tacticsByName = new LinkedHashMap<>();

    public AttackCatalog(ObjectMapper json) {
        try (InputStream in = getClass().getResourceAsStream("/attack/enterprise-attack.json")) {
            if (in == null) {
                throw new IllegalStateException("attack/enterprise-attack.json is missing from the classpath");
            }
            this.catalog = json.readValue(in, Catalog.class);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        catalog.techniques().forEach(t -> techniques.put(t.id(), t));
        catalog.tactics().forEach(t -> tacticsByName.put(t.name(), t));
    }

    public String attackVersion() {
        return catalog.attackVersion();
    }

    public String copyright() {
        return catalog.copyright();
    }

    public List<Tactic> tactics() {
        return catalog.tactics();
    }

    public List<Technique> techniques() {
        return catalog.techniques();
    }

    public Optional<Technique> technique(String id) {
        return Optional.ofNullable(id == null ? null : techniques.get(id));
    }

    public Optional<Tactic> tacticByName(String name) {
        return Optional.ofNullable(name == null ? null : tacticsByName.get(name));
    }

    /** Why a rule's mapping does not match this ATT&CK version, or empty if it does. */
    public Optional<String> problem(MitreTechnique mapping) {
        Optional<Technique> technique = technique(mapping.techniqueId());
        if (technique.isEmpty()) {
            return Optional.of(mapping.techniqueId() + " is not an active technique in ATT&CK " + attackVersion()
                    + " (revoked, deprecated or mistyped)");
        }
        Optional<Tactic> tactic = tacticByName(mapping.tactic());
        if (tactic.isEmpty()) {
            return Optional.of("\"" + mapping.tactic() + "\" is not a tactic in ATT&CK " + attackVersion());
        }
        if (!technique.get().tactics().contains(tactic.get().id())) {
            return Optional.of(mapping.techniqueId() + " is not under " + mapping.tactic() + " in ATT&CK " + attackVersion());
        }
        return Optional.empty();
    }
}
