package com.enterprise.siem.common.model;

import com.fasterxml.jackson.annotation.JsonIgnore;

import java.util.List;

/**
 * A Kafka message that can say whether it honours its contract (ADR-010). Checked by
 * {@code ContractValidatingJsonDeserializer} on every consumer, so a broken record is dead-lettered
 * at the door instead of failing (or being half-processed) deep inside a listener.
 *
 * <p>Evolution rules, shared by every contract: fields are only ever added, never renamed or retyped;
 * consumers ignore unknown fields; {@code schemaVersion} is bumped when a new field changes how a record
 * is read. So a consumer accepts a <em>newer</em> version (it simply doesn't use the new fields) and
 * rejects only records that are structurally invalid.
 */
public interface MessageContract {

    /** Version the producer wrote; records from before versioning read as 1. */
    Integer schemaVersion();

    /** Newest version this build knows; a higher {@link #schemaVersion()} means a newer producer. */
    @JsonIgnore
    int latestSchemaVersion();

    /** Fields the consumers depend on that are missing or invalid; empty when the record is usable. */
    @JsonIgnore
    List<String> contractViolations();

    /** Helper for implementations: collects the names of required values that are null or blank. */
    static List<String> missing(Object... namesAndValues) {
        java.util.ArrayList<String> problems = new java.util.ArrayList<>();
        for (int i = 0; i + 1 < namesAndValues.length; i += 2) {
            Object value = namesAndValues[i + 1];
            if (value == null || (value instanceof String s && s.isBlank())) {
                problems.add(namesAndValues[i] + " is required");
            }
        }
        return problems;
    }
}
