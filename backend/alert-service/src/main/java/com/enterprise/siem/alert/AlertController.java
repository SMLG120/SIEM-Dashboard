package com.enterprise.siem.alert;

import com.enterprise.siem.common.model.AlertStatus;
import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.SiemAlert;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {
    static final int MAX_PAGE_SIZE = 200;
    /** The v1 list endpoint returned the in-memory window; keep a comparable bound. */
    static final int LEGACY_LIST_LIMIT = 500;

    private final AlertRepository repository;
    private final AlertService alertService;
    private final SummaryCache summaryCache;

    public AlertController(AlertRepository repository, AlertService alertService, SummaryCache summaryCache) {
        this.repository = repository;
        this.alertService = alertService;
        this.summaryCache = summaryCache;
    }

    /** v1-compatible list: newest first, optionally filtered by status. */
    @GetMapping
    public List<SiemAlert> listAlerts(@RequestParam(required = false) String status) {
        List<AlertStatus> statuses = status == null || status.isBlank() ? List.of() : List.of(parse(AlertStatus.class, status));
        return repository.search(new AlertRepository.AlertQuery(statuses, List.of(), null, null, null, null,
                AlertRepository.Sort.CREATED, 0, LEGACY_LIST_LIMIT, null, false)).items(); // no count: unused here
    }

    /**
     * Filtered, paginated queue for the alerts page. Page with {@code cursor} (the previous response's
     * {@code nextCursor}): every page costs the same however deep (F9). {@code page} still works for
     * older clients. {@code total} is exact up to 10,000 ({@code totalExact} says whether it was capped).
     */
    @GetMapping("/search")
    public AlertRepository.Page search(
            @RequestParam(required = false) List<String> status,
            @RequestParam(required = false) List<String> severity,
            @RequestParam(required = false) String ruleId,
            @RequestParam(required = false) String assignedTo,
            @RequestParam(required = false) String sourceIp,
            @RequestParam(required = false) Instant from,
            @RequestParam(defaultValue = "created") String sort,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size,
            @RequestParam(required = false) String cursor) {
        if (page < 0 || page > 10_000 || size < 1 || size > MAX_PAGE_SIZE) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "page must be 0..10000 and size 1.." + MAX_PAGE_SIZE);
        }
        AlertRepository.Sort order = parse(AlertRepository.Sort.class, sort);
        AlertCursor after = null;
        if (cursor != null && !cursor.isBlank()) {
            if (page != 0) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "use either cursor or page, not both");
            }
            try {
                after = AlertCursor.decode(cursor, order);
            } catch (IllegalArgumentException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
            }
        }
        return repository.search(new AlertRepository.AlertQuery(
                status == null ? List.of() : status.stream().map(s -> parse(AlertStatus.class, s)).toList(),
                severity == null ? List.of() : severity.stream().map(s -> parse(EventSeverity.class, s)).toList(),
                blankToNull(ruleId), blankToNull(assignedTo), blankToNull(sourceIp), from,
                order, page, size, after, true));
    }

    @GetMapping("/summary")
    public AlertRepository.Summary summary() {
        return summaryCache.get(repository::summary); // ADR-016: at most once per ~5 s, however many tabs
    }

    /**
     * Forensic timeline (Phase 5): alerts about an IP or user in a window of at most 90 days, with their
     * workflow history. {@code to} defaults to now; {@code limit} 1-500 (default 200).
     */
    @GetMapping("/timeline")
    public AlertRepository.Timeline timeline(
            @RequestParam(required = false) String ip,
            @RequestParam(required = false) String user,
            @RequestParam @org.springframework.format.annotation.DateTimeFormat(iso = org.springframework.format.annotation.DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @org.springframework.format.annotation.DateTimeFormat(iso = org.springframework.format.annotation.DateTimeFormat.ISO.DATE_TIME) Instant to,
            @RequestParam(defaultValue = "200") int limit) {
        String cleanIp = ip == null || ip.isBlank() ? null : ip.trim();
        String cleanUser = user == null || user.isBlank() ? null : user.trim();
        if (cleanIp == null && cleanUser == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "ip or user is required");
        }
        if (cleanIp != null && (cleanIp.length() > 64 || !cleanIp.matches("[0-9A-Fa-f:.]+"))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "ip is not an IP address");
        }
        if (cleanUser != null && cleanUser.length() > 128) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "user is too long");
        }
        Instant end = to == null ? Instant.now() : to;
        if (!from.isBefore(end) || java.time.Duration.between(from, end).toDays() > 90) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "from must be before to, at most 90 days apart");
        }
        if (limit < 1 || limit > 500) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "limit must be between 1 and 500");
        }
        return repository.timeline(cleanIp, cleanUser, from, end, limit);
    }

    /**
     * Attack graph overlay (Phase 5): alerts per IP and per user in [from, to), at most 150 entities and
     * 30 days. {@code to} defaults to now.
     */
    @GetMapping("/entities")
    public List<AlertRepository.EntityAlerts> entities(
            @RequestParam(required = false) List<String> ip,
            @RequestParam(required = false) List<String> user,
            @RequestParam @org.springframework.format.annotation.DateTimeFormat(iso = org.springframework.format.annotation.DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @org.springframework.format.annotation.DateTimeFormat(iso = org.springframework.format.annotation.DateTimeFormat.ISO.DATE_TIME) Instant to) {
        List<String> ips = clean(ip);
        List<String> users = clean(user);
        if (ips.isEmpty() && users.isEmpty() || ips.size() + users.size() > 150) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Give 1 to 150 entities (ip or user)");
        }
        if (ips.stream().anyMatch(v -> v.length() > 64 || !v.matches("[0-9A-Fa-f:.]+"))
                || users.stream().anyMatch(v -> v.length() > 128)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid ip or user");
        }
        Instant end = to == null ? Instant.now() : to;
        if (!from.isBefore(end) || java.time.Duration.between(from, end).toDays() > 30) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "from must be before to, at most 30 days apart");
        }
        return repository.entityAlerts(ips, users, from, end);
    }

    /** Geo map (Phase 5): the {@code limit} (1-200) source IPs with the most alerts in the last {@code days} (1-90). */
    @GetMapping("/sources")
    public List<AlertRepository.EntityAlerts> sources(@RequestParam(defaultValue = "7") int days,
                                                      @RequestParam(defaultValue = "200") int limit) {
        if (days < 1 || days > 90 || limit < 1 || limit > 200) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "days must be 1-90 and limit 1-200");
        }
        return repository.topSources(Instant.now().minus(java.time.Duration.ofDays(days)), limit);
    }

    private static List<String> clean(List<String> values) {
        return values == null ? List.of() : values.stream().filter(v -> v != null && !v.isBlank()).map(String::trim).distinct().toList();
    }

    /** Alerts per MITRE technique over the last {@code days} days (1-365), for the ATT&CK coverage view. */
    @GetMapping("/mitre")
    public List<AlertRepository.TechniqueCount> techniqueCounts(@RequestParam(defaultValue = "30") int days) {
        if (days < 1 || days > 365) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "days must be between 1 and 365");
        }
        return repository.techniqueCounts(java.time.Instant.now().minus(java.time.Duration.ofDays(days)));
    }

    @GetMapping("/{id}")
    public SiemAlert alertById(@PathVariable String id) {
        return found(repository.findById(id));
    }

    @GetMapping("/{id}/workflow")
    public AlertDetail alertWorkflow(@PathVariable String id) {
        return found(repository.findDetail(id));
    }

    @GetMapping("/{id}/history")
    public List<AlertHistoryEntry> history(@PathVariable String id) {
        found(repository.findById(id));
        return repository.history(id);
    }

    @PostMapping("/{id}/acknowledge")
    public SiemAlert acknowledge(@PathVariable String id, @AuthenticationPrincipal Jwt jwt) {
        return transition(id, AlertStatus.ACKNOWLEDGED, jwt);
    }

    @PostMapping("/{id}/investigate")
    public SiemAlert investigate(@PathVariable String id, @AuthenticationPrincipal Jwt jwt) {
        return transition(id, AlertStatus.INVESTIGATING, jwt);
    }

    @PostMapping("/{id}/resolve")
    public SiemAlert resolve(@PathVariable String id, @AuthenticationPrincipal Jwt jwt) {
        return transition(id, AlertStatus.RESOLVED, jwt);
    }

    @PostMapping("/{id}/reopen")
    public SiemAlert reopen(@PathVariable String id, @AuthenticationPrincipal Jwt jwt) {
        return transition(id, AlertStatus.OPEN, jwt);
    }

    @PostMapping("/{id}/assign")
    public AlertDetail assign(@PathVariable String id, @Valid @RequestBody AssignRequest request,
                              @AuthenticationPrincipal Jwt jwt) {
        return found(alertService.assign(id, request.assignedTo().trim(), actor(jwt)));
    }

    @PostMapping("/{id}/notes")
    public AlertNote addNote(@PathVariable String id,
                             @Valid @RequestBody AlertNoteRequest request,
                             @AuthenticationPrincipal Jwt jwt) {
        return found(alertService.addNote(id, actor(jwt), request.text()));
    }

    private SiemAlert transition(String id, AlertStatus target, Jwt jwt) {
        try {
            return found(alertService.transition(id, target, actor(jwt), null));
        } catch (AlertService.InvalidTransitionException e) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, e.getMessage());
        }
    }

    private static <T> T found(Optional<T> value) {
        return value.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Alert not found"));
    }

    private static <E extends Enum<E>> E parse(Class<E> type, String value) {
        try {
            return Enum.valueOf(type, value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown " + type.getSimpleName() + " value");
        }
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    static String actor(Jwt jwt) {
        if (jwt == null) {
            return "unknown";
        }
        String username = jwt.getClaimAsString("preferred_username");
        return username == null ? jwt.getSubject() : username;
    }
}
