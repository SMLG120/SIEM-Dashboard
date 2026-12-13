package com.enterprise.siem.alert;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.time.Duration;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * The alert summary, kept in memory for a short TTL (ADR-016). Measured: its four whole-table
 * aggregates were 96% of database time under dashboard load, because every open tab recomputed them
 * every 10 s. Now they run at most once per TTL per instance, however many tabs are open.
 *
 * <ul>
 *   <li><b>TTL + jitter:</b> each value lives {@code ttl ± jitter}, so instances don't all expire together.</li>
 *   <li><b>Single-flight:</b> one caller computes; while it does, the others get the previous value
 *       (or, before the first value exists, wait for it). No stampede of identical queries.</li>
 *   <li><b>Eviction after commit:</b> a new alert or status change marks the value out of date once its
 *       transaction commits. Evicting earlier would let a concurrent read cache pre-commit data. A
 *       computation that overlaps an eviction is returned but not cached as fresh.</li>
 *   <li><b>Failure:</b> if recomputing fails and a previous value exists, that value is served.</li>
 * </ul>
 *
 * Metrics: {@code siem_cache_requests_total{cache,result=hit|miss|stale|fallback}} and
 * {@code siem_cache_compute_seconds{cache}}.
 */
public class InProcessSummaryCache implements SummaryCache {
    private static final Logger log = LoggerFactory.getLogger(InProcessSummaryCache.class);
    private static final String NAME = "alert_summary";

    private record Entry(AlertRepository.Summary value, long expiresAt) {
    }

    private final long ttlNanos;
    private final long jitterNanos;
    private final LongSupplier nanoClock;
    private final AtomicReference<Entry> entry = new AtomicReference<>();
    private final AtomicLong generation = new AtomicLong();
    private final ReentrantLock computing = new ReentrantLock();
    private final Counter hits;
    private final Counter misses;
    private final Counter stale;
    private final Counter fallbacks;
    private final Timer computeTime;

    public InProcessSummaryCache(Duration ttl, Duration jitter, MeterRegistry meters) {
        this(ttl, jitter, meters, System::nanoTime);
    }

    InProcessSummaryCache(Duration ttl, Duration jitter, MeterRegistry meters, LongSupplier nanoClock) {
        this.ttlNanos = Math.max(0, ttl.toNanos());
        this.jitterNanos = Math.max(0, Math.min(jitter.toNanos(), ttlNanos / 2));
        this.nanoClock = nanoClock;
        this.hits = counter(meters, "hit");
        this.misses = counter(meters, "miss");
        this.stale = counter(meters, "stale");
        this.fallbacks = counter(meters, "fallback");
        this.computeTime = Timer.builder("siem_cache_compute_seconds").tag("cache", NAME)
                .description("Time to compute a cached value").register(meters);
    }

    private static Counter counter(MeterRegistry meters, String result) {
        return Counter.builder("siem_cache_requests_total").tag("cache", NAME).tag("result", result)
                .description("Cache lookups by outcome").register(meters);
    }

    @Override
    public AlertRepository.Summary get(Supplier<AlertRepository.Summary> compute) {
        if (ttlNanos == 0) {
            misses.increment();
            return computeTime.record(compute);
        }
        Entry current = entry.get();
        if (fresh(current)) {
            hits.increment();
            return current.value();
        }
        if (current != null) {
            if (!computing.tryLock()) {
                stale.increment(); // someone is already recomputing: don't queue behind them
                return current.value();
            }
        } else {
            computing.lock(); // nothing to serve yet: wait for the first computation
        }
        try {
            Entry latest = entry.get();
            if (fresh(latest)) { // computed by the caller we waited for
                hits.increment();
                return latest.value();
            }
            misses.increment();
            long startedAt = generation.get();
            AlertRepository.Summary value;
            try {
                value = computeTime.record(compute);
            } catch (RuntimeException e) {
                if (latest == null) {
                    throw e;
                }
                fallbacks.increment();
                log.warn("Alert summary recomputation failed; serving the previous value: {}", e.toString());
                return latest.value();
            }
            // A write committed during the computation: the result may predate it, so don't keep it as fresh.
            long expiresAt = generation.get() == startedAt ? nanoClock.getAsLong() + nextTtlNanos() : nanoClock.getAsLong();
            entry.set(new Entry(value, expiresAt));
            return value;
        } finally {
            computing.unlock();
        }
    }

    @Override
    public void invalidateAfterCommit() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    invalidate();
                }
            });
        } else {
            invalidate();
        }
    }

    private void invalidate() {
        generation.incrementAndGet();
        long now = nanoClock.getAsLong();
        // Keep the value (it can still be served while a caller recomputes), but mark it expired.
        entry.updateAndGet(e -> e == null ? null : new Entry(e.value(), now));
    }

    private boolean fresh(Entry e) {
        return e != null && e.expiresAt() - nanoClock.getAsLong() > 0;
    }

    long nextTtlNanos() {
        return jitterNanos == 0 ? ttlNanos : ttlNanos + ThreadLocalRandom.current().nextLong(-jitterNanos, jitterNanos + 1);
    }
}
