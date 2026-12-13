package com.enterprise.siem.alert;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** ADR-016: the alert summary is computed at most once per TTL, whatever the number of callers. */
class InProcessSummaryCacheTest {
    private final SimpleMeterRegistry meters = new SimpleMeterRegistry();
    private final AtomicLong clock = new AtomicLong(1_000_000_000L); // fake nanoTime
    private final AtomicInteger computations = new AtomicInteger();

    private InProcessSummaryCache cache(Duration ttl, Duration jitter) {
        return new InProcessSummaryCache(ttl, jitter, meters, clock::get);
    }

    private AlertRepository.Summary compute() {
        int n = computations.incrementAndGet();
        return new AlertRepository.Summary(n, Map.of(), Map.of(), List.of());
    }

    @AfterEach
    void clearSynchronization() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
    }

    private double count(String result) {
        return meters.counter("siem_cache_requests_total", "cache", "alert_summary", "result", result).count();
    }

    @Test
    void servesTheCachedValueUntilItExpires() {
        InProcessSummaryCache cache = cache(Duration.ofSeconds(5), Duration.ZERO);
        assertThat(cache.get(this::compute).total()).isEqualTo(1);
        clock.addAndGet(Duration.ofSeconds(4).toNanos());
        assertThat(cache.get(this::compute).total()).isEqualTo(1);
        clock.addAndGet(Duration.ofSeconds(2).toNanos());
        assertThat(cache.get(this::compute).total()).isEqualTo(2);
        assertThat(count("hit")).isEqualTo(1);
        assertThat(count("miss")).isEqualTo(2);
    }

    @Test
    void jitterKeepsExpiryWithinTheConfiguredBand() {
        InProcessSummaryCache cache = cache(Duration.ofSeconds(5), Duration.ofSeconds(1));
        for (int i = 0; i < 50; i++) {
            long ttl = cache.nextTtlNanos();
            assertThat(ttl).isBetween(Duration.ofSeconds(4).toNanos(), Duration.ofSeconds(6).toNanos());
        }
    }

    @Test
    void concurrentCallersShareOneComputation() throws Exception {
        InProcessSummaryCache cache = cache(Duration.ofSeconds(5), Duration.ZERO);
        CountDownLatch inside = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(16);
        try {
            List<Future<AlertRepository.Summary>> results = new ArrayList<>();
            for (int i = 0; i < 16; i++) {
                results.add(pool.submit(() -> cache.get(() -> {
                    inside.countDown();
                    try {
                        release.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return compute();
                })));
            }
            assertThat(inside.await(5, TimeUnit.SECONDS)).isTrue();
            Thread.sleep(200); // let the other 15 pile up behind the first computation
            release.countDown();
            for (Future<AlertRepository.Summary> result : results) {
                assertThat(result.get(5, TimeUnit.SECONDS).total()).isEqualTo(1);
            }
        } finally {
            pool.shutdownNow();
        }
        assertThat(computations).hasValue(1);
    }

    @Test
    void anExpiredValueIsServedWhileAnotherCallerRecomputes() throws Exception {
        InProcessSummaryCache cache = cache(Duration.ofSeconds(5), Duration.ZERO);
        cache.get(this::compute);
        clock.addAndGet(Duration.ofSeconds(6).toNanos());
        CountDownLatch inside = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<AlertRepository.Summary> slow = pool.submit(() -> cache.get(() -> {
                inside.countDown();
                try {
                    release.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return compute();
            }));
            assertThat(inside.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(cache.get(this::compute).total()).as("previous value, no waiting").isEqualTo(1);
            release.countDown();
            assertThat(slow.get(5, TimeUnit.SECONDS).total()).isEqualTo(2);
        } finally {
            pool.shutdownNow();
        }
        assertThat(count("stale")).isEqualTo(1);
    }

    @Test
    void aWriteEvictsOnlyOnceItsTransactionCommits() {
        InProcessSummaryCache cache = cache(Duration.ofSeconds(5), Duration.ZERO);
        cache.get(this::compute);
        TransactionSynchronizationManager.initSynchronization();
        cache.invalidateAfterCommit();
        assertThat(cache.get(this::compute).total()).as("not committed yet").isEqualTo(1);
        TransactionSynchronizationManager.getSynchronizations().forEach(TransactionSynchronization::afterCommit);
        TransactionSynchronizationManager.clearSynchronization();
        assertThat(cache.get(this::compute).total()).isEqualTo(2);
    }

    @Test
    void aComputationThatOverlapsAWriteIsNotCachedAsFresh() {
        InProcessSummaryCache cache = cache(Duration.ofSeconds(5), Duration.ZERO);
        // The write commits while the summary is being computed: the result may predate it.
        assertThat(cache.get(() -> {
            cache.invalidateAfterCommit(); // no transaction: evicts immediately
            return compute();
        }).total()).isEqualTo(1);
        assertThat(cache.get(this::compute).total()).as("recomputed, not the overlapping result").isEqualTo(2);
    }

    @Test
    void aFailedRecomputationFallsBackToThePreviousValue() {
        InProcessSummaryCache cache = cache(Duration.ofSeconds(5), Duration.ZERO);
        cache.get(this::compute);
        clock.addAndGet(Duration.ofSeconds(6).toNanos());
        assertThat(cache.get(() -> {
            throw new IllegalStateException("database unavailable");
        }).total()).isEqualTo(1);
        InProcessSummaryCache empty = cache(Duration.ofSeconds(5), Duration.ZERO);
        assertThatThrownBy(() -> empty.get(() -> {
            throw new IllegalStateException("database unavailable");
        })).hasMessage("database unavailable");
    }

    @Test
    void zeroTtlDisablesCaching() {
        InProcessSummaryCache cache = cache(Duration.ZERO, Duration.ZERO);
        cache.get(this::compute);
        cache.get(this::compute);
        assertThat(computations).hasValue(2);
    }
}
