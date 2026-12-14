package com.enterprise.siem.ingestion;

import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.SecurityEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.jdbc.test.autoconfigure.JdbcTest;
import org.springframework.context.annotation.Import;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

@JdbcTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({EventRepository.class, EventGraphRepository.class})
@ImportAutoConfiguration(JacksonAutoConfiguration.class)
class EventGraphRepositoryTest {
    private static final Instant T0 = Instant.parse("2099-09-01T00:00:00Z");
    private static final Instant T1 = T0.plusSeconds(3600);

    @Autowired
    private EventRepository events;

    @Autowired
    private EventGraphRepository graphs;

    private int seq;

    /** 203.0.113.66 brute-forces root on 10.0.0.5, logs in as svc, and svc moves to 10.0.0.9 over SMB. */
    @BeforeEach
    void story() {
        for (int i = 0; i < 5; i++) add("LOGIN_FAILURE", "203.0.113.66", "10.0.0.5", 22, "root", null);
        add("LOGIN_SUCCESS", "203.0.113.66", "10.0.0.5", 22, "svc", null);
        add("NETWORK_FLOW", "10.0.0.5", "10.0.0.9", 445, "svc", "ws-17");
        add("NETWORK_FLOW", "10.0.0.5", "10.0.0.9", 139, "svc", "ws-17");
        add("DNS_QUERY", "10.1.1.1", "8.8.8.8", 53, "bob", "ws-99"); // unrelated
    }

    private void add(String type, String src, String dst, int port, String user, String host) {
        events.insert(new SecurityEvent("graph-" + (seq++), T0.plusSeconds(seq), type, EventSeverity.LOW, "NET",
                src, host, dst, port, user, null));
    }

    private static Set<String> edges(EventGraphRepository.Graph g) {
        return g.edges().stream().map(e -> e.kind() + " " + e.source() + " > " + e.target()).collect(Collectors.toSet());
    }

    @Test
    void oneHopShowsWhatTheSeedTouched() {
        var g = graphs.expand(List.of("ip:203.0.113.66"), T0, T1, 1, 100);

        assertThat(edges(g)).containsExactlyInAnyOrder(
                "NETWORK ip:203.0.113.66 > ip:10.0.0.5",
                "ACTED_AS ip:203.0.113.66 > user:root",
                "ACTED_AS ip:203.0.113.66 > user:svc");
        var network = g.edges().stream().filter(e -> e.kind() == EventGraphRepository.EdgeKind.NETWORK).findFirst().orElseThrow();
        assertThat(network.events()).isEqualTo(6);
        assertThat(network.eventTypes()).containsEntry("LOGIN_FAILURE", 5L).containsEntry("LOGIN_SUCCESS", 1L);
        assertThat(network.ports()).containsExactly(22);
        assertThat(g.nodes()).filteredOn(EventGraphRepository.Node::seed).extracting(EventGraphRepository.Node::value)
                .containsExactly("203.0.113.66");
        assertThat(g.truncated()).isFalse();
    }

    @Test
    void twoHopsFollowTheLateralMovementButNotUnrelatedTraffic() {
        var g = graphs.expand(List.of("ip:203.0.113.66"), T0, T1, 2, 100);

        assertThat(edges(g)).contains(
                "NETWORK ip:10.0.0.5 > ip:10.0.0.9",
                "ACTED_AS ip:10.0.0.5 > user:svc",
                "ON_HOST user:svc > host:ws-17");
        var entry = g.edges().stream().filter(e -> e.target().equals("ip:10.0.0.5")).findFirst().orElseThrow();
        assertThat(entry.events()).as("found again when 10.0.0.5 is expanded, but counted once").isEqualTo(6);
        var smb = g.edges().stream().filter(e -> e.target().equals("ip:10.0.0.9")).findFirst().orElseThrow();
        assertThat(smb.events()).isEqualTo(2);
        assertThat(smb.ports()).containsExactly(139, 445);
        assertThat(g.nodes()).extracting(EventGraphRepository.Node::id).doesNotContain("ip:10.1.1.1", "user:bob");
        assertThat(g.nodes()).filteredOn(n -> n.id().equals("ip:10.0.0.9")).singleElement()
                .satisfies(n -> assertThat(n.hop()).isEqualTo(2));
    }

    @Test
    void edgeCapTruncatesAndSaysSo() {
        var g = graphs.expand(List.of("ip:203.0.113.66"), T0, T1, 2, 2);

        assertThat(g.edges()).hasSize(2);
        assertThat(g.truncated()).isTrue();
    }

    @Test
    void windowExcludesOlderEvents() {
        assertThat(graphs.expand(List.of("ip:203.0.113.66"), T1, T1.plusSeconds(60), 2, 100).edges()).isEmpty();
    }
}
