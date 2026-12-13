package com.enterprise.siem.alert;

import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.SiemAlert;
import com.enterprise.siem.common.web.KeysetCursor;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;

/**
 * Position after the last alert of a page (F9). Carries the sort it was made for, so a cursor from one
 * sort order can't be replayed against another (that would silently skip or repeat alerts).
 *
 * @param rank severity rank of the last row; only used by {@link AlertRepository.Sort#SEVERITY}
 */
public record AlertCursor(AlertRepository.Sort sort, int rank, Instant createdAt, String id) {

    /** Must match {@code AlertRepository.SEVERITY_RANK}, the SQL the database sorts by. */
    static int rank(EventSeverity severity) {
        return switch (severity) {
            case CRITICAL -> 5;
            case HIGH -> 4;
            case MEDIUM -> 3;
            case LOW -> 2;
            case null, default -> 1;
        };
    }

    static AlertCursor after(SiemAlert last, AlertRepository.Sort sort) {
        return new AlertCursor(sort, rank(last.severity()), last.createdAt(), last.id());
    }

    public String encode() {
        return KeysetCursor.encode(sort.name(), Integer.toString(rank), createdAt.toString(), id);
    }

    /** @throws IllegalArgumentException if malformed or made for another sort */
    public static AlertCursor decode(String token, AlertRepository.Sort expected) {
        List<String> parts = KeysetCursor.decode(token, 4);
        try {
            AlertRepository.Sort sort = AlertRepository.Sort.valueOf(parts.get(0));
            if (sort != expected) {
                throw new IllegalArgumentException("cursor belongs to sort " + sort.name().toLowerCase());
            }
            int rank = Integer.parseInt(parts.get(1));
            if (rank < 1 || rank > 5 || parts.get(3).isEmpty()) {
                throw new IllegalArgumentException("invalid cursor");
            }
            return new AlertCursor(sort, rank, Instant.parse(parts.get(2)), parts.get(3));
        } catch (DateTimeParseException | NumberFormatException e) {
            throw new IllegalArgumentException("invalid cursor");
        }
    }
}
