package com.enterprise.siem.audit;

import com.enterprise.siem.audit.AuditChainVerifier.ChainReport;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.jdbc.test.autoconfigure.JdbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadLocalRandom;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Two writers appending to the same chain at once (e.g. two replicas during a Kafka rebalance) must
 * still produce one linear chain. Runs with real, committed transactions. The append-only table cannot be
 * cleaned up, so this class uses its own database: committed rows in the shared one broke other audit tests
 * whenever this class happened to run first.
 */
@JdbcTest(properties = "spring.datasource.url=jdbc:tc:postgresql:16-alpine:///siem_chain_concurrency")
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({AuditRepository.class, AuditChainVerifier.class})
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class AuditChainConcurrencyTest {

    @Autowired
    private AuditRepository repository;

    @Autowired
    private AuditChainVerifier verifier;

    @Test
    void concurrentAppendsToOneChainStayLinear() throws Exception {
        int partition = 1_000 + ThreadLocalRandom.current().nextInt(1_000_000);
        int writers = 4;
        int perWriter = 25;
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(writers);
        try {
            List<Future<?>> results = new ArrayList<>();
            for (int w = 0; w < writers; w++) {
                int writer = w;
                results.add(pool.submit(() -> {
                    start.await();
                    for (int i = 0; i < perWriter; i++) {
                        repository.append(Instant.now(), "writer-" + writer, "ALERT_ASSIGNED", "ALERT", "concurrency-" + i,
                                null, "siem.audit", partition, (long) writer * perWriter + i, null);
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> result : results) {
                result.get();
            }
        } finally {
            pool.shutdownNow();
        }

        ChainReport chain = verifier.verify().chains().stream()
                .filter(c -> c.chainId().equals(AuditChain.chainId("siem.audit", partition)))
                .findFirst().orElseThrow();
        assertThat(chain.valid()).as(chain.problem()).isTrue();
        assertThat(chain.entries()).isEqualTo((long) writers * perWriter);
    }
}
