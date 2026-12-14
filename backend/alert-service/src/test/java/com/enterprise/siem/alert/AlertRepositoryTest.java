package com.enterprise.siem.alert;

import com.enterprise.siem.common.outbox.SiemOutboxAutoConfiguration;
import com.enterprise.siem.common.model.AlertStatus;
import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.SiemAlert;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.jdbc.test.autoconfigure.JdbcTest;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.context.annotation.Import;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

// A small count cap so the capped-total path is testable without 10,000 rows.
@JdbcTest(properties = "siem.alerts.count-cap=5")
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({AlertRepository.class, AlertService.class, SummaryCacheConfig.class})
// AlertService writes history through the outbox (ADR-008)
@ImportAutoConfiguration({JacksonAutoConfiguration.class, SiemOutboxAutoConfiguration.class})
class AlertRepositoryTest {

    @Autowired
    private AlertRepository repository;

    @Test
    void insertsAndReadsAlertsWithWorkflowState() {
        SiemAlert alert = alert("ALT-001");
        repository.insert(alert);
        repository.updateStatus(alert.withStatus(AlertStatus.INVESTIGATING));
        repository.assign("ALT-001", "soc.manager");
        repository.insertNote("ALT-001", new AlertNote("AN-1", "analyst01", "Persisted note", Instant.now()));
        repository.insert(alert);

        assertEquals(1, repository.count());

        List<AlertDetail> recent = repository.recent(10);
        assertEquals(1, recent.size());

        AlertDetail detail = recent.get(0);
        assertEquals(AlertStatus.INVESTIGATING, detail.alert().status());
        assertEquals("soc.manager", detail.assignedTo());
        assertEquals(1, detail.notes().size());
        assertEquals("Persisted note", detail.notes().get(0).text());
    }

    @Test
    void notesAttachToCorrectAlert() {
        repository.insert(alert("ALT-001"));
        repository.insert(alert("ALT-002"));
        repository.insertNote("ALT-002", new AlertNote("AN-9", "analyst02", "Second alert note", Instant.now()));

        List<AlertDetail> recent = repository.recent(10);
        assertTrue(recent.stream()
                .filter(detail -> detail.alert().id().equals("ALT-001"))
                .allMatch(detail -> detail.notes().isEmpty()));
        assertEquals(1, recent.stream()
                .filter(detail -> detail.alert().id().equals("ALT-002"))
                .findFirst().orElseThrow().notes().size());
    }

    @Autowired
    private AlertService service;

    @Autowired
    private org.springframework.jdbc.core.simple.JdbcClient jdbc;

    @Test
    void v2FieldsRoundTripThroughTheDatabase() {
        SiemAlert v2 = new SiemAlert("ALT-V2", Instant.parse("2026-01-01T00:00:00Z"), "SIEM-1008", "Brute", "d",
                EventSeverity.HIGH, "LOGIN_FAILURE", "e5", "1.2.3.4", "bob", AlertStatus.OPEN, 4,
                List.of(new com.enterprise.siem.common.model.MitreTechnique("Credential Access", "T1110.001", "Password Guessing")),
                new com.enterprise.siem.common.model.AlertEvidence("THRESHOLD", List.of("count = 5 >= 5"),
                        List.of("e1", "e5"), 5, "sourceIp=1.2.3.4", 300, Instant.parse("2025-12-31T23:58:00Z"),
                        Instant.parse("2026-01-01T00:00:00Z")),
                SiemAlert.CURRENT_SCHEMA_VERSION);
        assertTrue(repository.insert(v2));
        assertTrue(!repository.insert(v2), "redelivery is a no-op");

        SiemAlert read = repository.findById("ALT-V2").orElseThrow();
        assertEquals(4, read.ruleVersion());
        assertEquals("T1110.001", read.mitre().getFirst().techniqueId());
        assertEquals(List.of("e1", "e5"), read.evidence().eventIds());
        assertEquals("sourceIp=1.2.3.4", read.evidence().groupKey());
    }

    @Test
    void workflowWritesHistoryAndRejectsInvalidTransitions() {
        service.record(alert("ALT-WF"));
        service.transition("ALT-WF", AlertStatus.INVESTIGATING, "analyst01", null);
        service.assign("ALT-WF", "analyst02", "soc.manager");
        service.addNote("ALT-WF", "analyst02", "checked VPN logs");
        service.transition("ALT-WF", AlertStatus.RESOLVED, "analyst02", null);
        org.junit.jupiter.api.Assertions.assertThrows(AlertService.InvalidTransitionException.class,
                () -> service.transition("ALT-WF", AlertStatus.ACKNOWLEDGED, "analyst01", null));

        List<AlertHistoryEntry> history = repository.history("ALT-WF");
        assertEquals(List.of("CREATED", "INVESTIGATING", "ASSIGNED", "NOTE_ADDED", "RESOLVED"),
                history.stream().map(AlertHistoryEntry::action).toList());
        assertEquals("analyst01", history.get(1).actor());
        assertEquals(AlertStatus.OPEN, history.get(1).fromStatus());
        assertEquals(AlertStatus.RESOLVED, repository.findById("ALT-WF").orElseThrow().status());
    }

    @Test
    void techniqueCountsUnnestTheMappingWithinTheWindow() {
        // Far-future timestamps keep other tests' rows out of the window.
        Instant base = Instant.parse("2099-06-01T00:00:00Z");
        var bruteForce = new com.enterprise.siem.common.model.MitreTechnique("Credential Access", "T1110.001", "Password Guessing");
        var scan = new com.enterprise.siem.common.model.MitreTechnique("Discovery", "T1046", "Network Service Discovery");
        insertWithMitre("MITRE-1", base.plusSeconds(10), List.of(bruteForce));
        insertWithMitre("MITRE-2", base.plusSeconds(20), List.of(bruteForce, scan));
        insertWithMitre("MITRE-3", base.minusSeconds(3600), List.of(scan)); // before the window
        insertWithMitre("MITRE-4", base.plusSeconds(30), List.of());        // no mapping

        var counts = repository.techniqueCounts(base);
        assertEquals(2, counts.size());
        assertEquals("T1110.001", counts.getFirst().techniqueId());
        assertEquals(2, counts.getFirst().alerts());
        assertEquals(base.plusSeconds(20), counts.getFirst().lastSeen());
        assertEquals(1, counts.get(1).alerts());
    }

    @Test
    void timelineReturnsAnIpsOrUsersAlertsInTheWindowWithHistory() {
        Instant base = Instant.parse("2099-07-01T00:00:00Z");
        insertWithMitre("TL-1", base.plusSeconds(10), List.of());                 // ip 1.2.3.4, user bob
        insertWithMitre("TL-2", base.plusSeconds(20), List.of());
        insertWithMitre("TL-OUT", base.minusSeconds(10), List.of());              // before the window
        repository.appendHistory(new AlertHistoryEntry("TL-2", "ACKNOWLEDGED", AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED,
                "analyst", "looking", base.plusSeconds(30)));

        var byIp = repository.timeline("1.2.3.4", null, base, base.plusSeconds(3600), 10);
        assertEquals(List.of("TL-2", "TL-1"), byIp.alerts().stream().map(a -> a.alert().id()).toList());
        assertEquals(1, byIp.history().size());
        assertTrue(!byIp.truncated());

        var limited = repository.timeline(null, "bob", base, base.plusSeconds(3600), 1);
        assertEquals(1, limited.alerts().size());
        assertTrue(limited.truncated(), "one more alert exists than the limit");
        assertEquals(0, repository.timeline("9.9.9.9", null, base, base.plusSeconds(3600), 10).alerts().size());
    }

    @Test
    void entityAlertsCountPerIpAndUserWithTheHighestSeverity() {
        Instant base = Instant.parse("2099-10-01T00:00:00Z");
        insertWithMitre("EN-1", base.plusSeconds(10), List.of());   // ip 1.2.3.4, user bob
        insertWithMitre("EN-2", base.plusSeconds(20), List.of());
        insertWithMitre("EN-OLD", base.minusSeconds(10), List.of());

        var rows = repository.entityAlerts(List.of("1.2.3.4", "9.9.9.9"), List.of("bob"), base, base.plusSeconds(3600));

        assertEquals(2, rows.size(), "nothing for an IP without alerts");
        var ip = rows.stream().filter(r -> r.kind().equals("ip")).findFirst().orElseThrow();
        assertEquals("1.2.3.4", ip.value());
        assertEquals(2, ip.alerts());
        assertEquals(base.plusSeconds(20), ip.lastAlert());
        assertEquals(com.enterprise.siem.common.model.EventSeverity.HIGH, ip.maxSeverity());
        assertEquals(2, rows.stream().filter(r -> r.kind().equals("user")).findFirst().orElseThrow().alerts());
    }

    @Test
    void topSourcesRankIpsByAlertCountSinceTheCutoff() {
        Instant base = Instant.parse("2099-11-01T00:00:00Z");
        insertWithMitre("TS-1", base.plusSeconds(1), List.of());
        insertWithMitre("TS-2", base.plusSeconds(2), List.of());
        insertWithMitre("TS-OLD", base.minusSeconds(5), List.of());

        var top = repository.topSources(base, 5);
        assertEquals(1, top.size(), "only alerts since the cutoff, one row per IP");
        assertEquals("1.2.3.4", top.getFirst().value());
        assertEquals(2, top.getFirst().alerts());
        assertEquals(1, repository.topSources(base, 1).size());
    }

    private void insertWithMitre(String id, Instant at, List<com.enterprise.siem.common.model.MitreTechnique> mitre) {
        assertTrue(repository.insert(new SiemAlert(id, at, "SIEM-1008", "Brute", "d", EventSeverity.HIGH, "LOGIN_FAILURE",
                "e-" + id, "1.2.3.4", "bob", AlertStatus.OPEN, 1, mitre, null, SiemAlert.CURRENT_SCHEMA_VERSION)));
    }

    @Test
    void historyIsAppendOnlyInTheDatabase() {
        service.record(alert("ALT-AO"));
        org.junit.jupiter.api.Assertions.assertThrows(Exception.class,
                () -> jdbc.sql("UPDATE siem_alert_history SET actor = 'mallory' WHERE alert_id = 'ALT-AO'").update());
    }

    @Test
    void searchFiltersAndSortsBySeverityRank() {
        Instant now = Instant.now();
        for (EventSeverity sev : List.of(EventSeverity.LOW, EventSeverity.CRITICAL, EventSeverity.MEDIUM)) {
            repository.insert(new SiemAlert("S-" + sev, now, "SIEM-9999", "r", "d", sev, "X", "e", "9.9.9.9", "u",
                    AlertStatus.OPEN));
        }
        AlertRepository.Page page = repository.search(new AlertRepository.AlertQuery(List.of(AlertStatus.OPEN), List.of(),
                "SIEM-9999", null, null, null, AlertRepository.Sort.SEVERITY, 0, 2, null, true));
        assertEquals(3, page.total());
        assertTrue(page.totalExact());
        assertEquals(List.of(EventSeverity.CRITICAL, EventSeverity.MEDIUM),
                page.items().stream().map(SiemAlert::severity).toList());
    }

    /** F9: keyset pages visit every match exactly once, in sort order, even when timestamps tie. */
    @Test
    void cursorPagesVisitEveryAlertOnceInOrder() {
        Instant tied = Instant.parse("2026-03-01T12:00:00Z");
        List<EventSeverity> severities = List.of(EventSeverity.LOW, EventSeverity.CRITICAL, EventSeverity.HIGH,
                EventSeverity.CRITICAL, EventSeverity.MEDIUM, EventSeverity.HIGH, EventSeverity.LOW);
        for (int i = 0; i < severities.size(); i++) {
            // Four alerts share one timestamp: only the id tiebreaker keeps their order stable.
            Instant at = i < 4 ? tied : tied.minusSeconds(i);
            repository.insert(new SiemAlert("K-" + i, at, "SIEM-7777", "r", "d", severities.get(i), "X", "e",
                    "9.9.9.9", "u", AlertStatus.OPEN));
        }
        for (AlertRepository.Sort sort : AlertRepository.Sort.values()) {
            List<String> expected = repository.search(query("SIEM-7777", sort, 50, null)).items().stream().map(SiemAlert::id).toList();
            assertEquals(7, expected.size());

            List<String> walked = new java.util.ArrayList<>();
            String cursor = null;
            int pages = 0;
            do {
                AlertRepository.Page page = repository.search(query("SIEM-7777", sort, 3, cursor == null ? null
                        : AlertCursor.decode(cursor, sort)));
                page.items().forEach(a -> walked.add(a.id()));
                cursor = page.nextCursor();
                pages++;
            } while (cursor != null);
            assertEquals(expected, walked, "cursor walk for sort " + sort);
            assertEquals(3, pages, "7 alerts in pages of 3, and no empty trailing page");
        }
    }

    @Test
    void totalIsExactUpToTheCapThenALowerBound() {
        for (int i = 0; i < 7; i++) {
            repository.insert(new SiemAlert("C-" + i, Instant.now(), "SIEM-6666", "r", "d", EventSeverity.LOW, "X", "e",
                    "9.9.9.9", "u", AlertStatus.OPEN));
        }
        AlertRepository.Page page = repository.search(query("SIEM-6666", AlertRepository.Sort.CREATED, 2, null));
        assertEquals(5, page.total());
        org.junit.jupiter.api.Assertions.assertFalse(page.totalExact(), "7 matches with a cap of 5");
        assertEquals(2, page.items().size());
    }

    /** Filtered by the test's own rule: other test classes commit alerts to the shared test database. */
    private static AlertRepository.AlertQuery query(String ruleId, AlertRepository.Sort sort, int size, AlertCursor after) {
        return new AlertRepository.AlertQuery(List.of(), List.of(), ruleId, null, null, null, sort, 0, size, after, true);
    }

    private SiemAlert alert(String id) {
        return new SiemAlert(
                id,
                Instant.now(),
                "SIEM-1001",
                "Test Rule",
                "persisted alert",
                EventSeverity.HIGH,
                "LOGIN_FAILURE",
                "EVT-" + id,
                "10.0.0.1",
                "analyst",
                AlertStatus.OPEN
        );
    }
}