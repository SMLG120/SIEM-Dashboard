package com.enterprise.siem.alert;

import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.web.KeysetCursor;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AlertCursorTest {
    private static final Instant AT = Instant.parse("2026-03-01T12:00:00.123456Z");

    @Test
    void roundTripsIncludingMicroseconds() {
        AlertCursor cursor = new AlertCursor(AlertRepository.Sort.SEVERITY, 4, AT, "id.with|odd/chars");
        assertThat(AlertCursor.decode(cursor.encode(), AlertRepository.Sort.SEVERITY)).isEqualTo(cursor);
    }

    @Test
    void aCursorOnlyWorksWithTheSortItWasMadeFor() {
        String created = new AlertCursor(AlertRepository.Sort.CREATED, 3, AT, "a").encode();
        assertThatThrownBy(() -> AlertCursor.decode(created, AlertRepository.Sort.SEVERITY))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("sort created");
    }

    @Test
    void malformedOrTamperedCursorsAreRejected() {
        for (String bad : new String[]{"", "x", "a.b.c", "!!!.b.c.d", "x".repeat(600),
                KeysetCursor.encode("CREATED", "9", AT.toString(), "a"),
                KeysetCursor.encode("CREATED", "3", "yesterday", "a"),
                KeysetCursor.encode("CREATED", "3", AT.toString(), ""),
                KeysetCursor.encode("NEWEST", "3", AT.toString(), "a")}) {
            assertThatThrownBy(() -> AlertCursor.decode(bad, AlertRepository.Sort.CREATED))
                    .as(bad).isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    void rankMatchesTheSqlSeverityRank() {
        assertThat(AlertCursor.rank(EventSeverity.CRITICAL)).isEqualTo(5);
        assertThat(AlertCursor.rank(EventSeverity.HIGH)).isEqualTo(4);
        assertThat(AlertCursor.rank(EventSeverity.MEDIUM)).isEqualTo(3);
        assertThat(AlertCursor.rank(EventSeverity.LOW)).isEqualTo(2);
        assertThat(AlertCursor.rank(EventSeverity.INFO)).isEqualTo(1);
    }
}
