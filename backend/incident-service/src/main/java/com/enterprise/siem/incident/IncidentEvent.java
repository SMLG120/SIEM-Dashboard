package com.enterprise.siem.incident;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;

/**
 * One change to an incident, published on {@code siem.incidents} through the outbox. v2 adds the actor
 * and detail of the timeline entry so the audit service can attribute every change.
 */
public record IncidentEvent(
        String incidentId,
        String title,
        String action,
        Instant at,
        String actor,
        String detail
) {
    /** Version of the {@code siem.incidents} envelope (ADR-010). */
    public static final int SCHEMA_VERSION = 2;

    @JsonProperty("schemaVersion")
    public int schemaVersion() {
        return SCHEMA_VERSION;
    }

    public IncidentEvent(String incidentId, String title, String action, Instant at) {
        this(incidentId, title, action, at, null, null);
    }
}
