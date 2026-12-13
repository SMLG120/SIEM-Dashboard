package com.enterprise.siem.alert;

import java.util.function.Supplier;

/**
 * Cache for the alert summary (ADR-016). PostgreSQL stays the source of truth; this only limits how
 * often the summary's whole-table aggregates run. In-process today; a Redis implementation can replace
 * it once alert-service runs more than one instance.
 */
public interface SummaryCache {
    AlertRepository.Summary get(Supplier<AlertRepository.Summary> compute);

    /** Marks the cached summary out of date once the current transaction commits (at once if there is none). */
    void invalidateAfterCommit();
}
