package com.enterprise.siem.alert;

import com.enterprise.siem.common.model.AlertStatus;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;

/** One immutable line of an alert's investigation history (stored append-only). */
public record AlertHistoryEntry(
        String alertId,
        String action,
        AlertStatus fromStatus,
        AlertStatus toStatus,
        String actor,
        String detail,
        Instant occurredAt
) {
    /** Version of the {@code siem.audit} envelope (ADR-010); v1 is the original shape. */
    public static final int SCHEMA_VERSION = 1;

    @JsonProperty("schemaVersion")
    public int schemaVersion() {
        return SCHEMA_VERSION;
    }
}
