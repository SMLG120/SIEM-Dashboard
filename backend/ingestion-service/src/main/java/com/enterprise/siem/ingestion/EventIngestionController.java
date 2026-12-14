package com.enterprise.siem.ingestion;

import com.enterprise.siem.common.model.EventSeverity;
import com.enterprise.siem.common.model.SecurityEvent;
import com.enterprise.siem.common.validation.IpAddress;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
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

@RestController
@RequestMapping("/api/events")
public class EventIngestionController {
    static final int MAX_BATCH_SIZE = 500;
    static final int MAX_PAGE_SIZE = 500;

    private final EventIngestService ingestService;
    private final EventRepository events;
    private final EventGraphRepository graphs;
    private final UebaService ueba;

    public EventIngestionController(EventIngestService ingestService, EventRepository events, EventGraphRepository graphs,
                                    UebaService ueba) {
        this.graphs = graphs;
        this.ueba = ueba;
        this.ingestService = ingestService;
        this.events = events;
    }

    /**
     * Newest-first page of events. For the next page pass the last item's {@code timestamp} and
     * {@code id} as {@code beforeTimestamp} and {@code beforeId}.
     */
    @GetMapping
    public List<SecurityEvent> list(
            @RequestParam(defaultValue = "200") @Min(1) @Max(MAX_PAGE_SIZE) int limit,
            @RequestParam(required = false) EventSeverity severity,
            @RequestParam(required = false) @Size(max = 64) String eventType,
            @RequestParam(required = false) @IpAddress String sourceIp,
            @RequestParam(required = false) @IpAddress String ip,
            @RequestParam(required = false) @Size(max = 128) String userName,
            @RequestParam(required = false) @Size(max = 128) String sourceHost,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant beforeTimestamp,
            @RequestParam(required = false) @Size(max = 64) String beforeId) {
        if ((beforeTimestamp == null) != (beforeId == null)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "beforeTimestamp and beforeId go together");
        }
        EventRepository.Cursor cursor = beforeTimestamp == null ? null : new EventRepository.Cursor(beforeTimestamp, beforeId);
        return events.search(new EventRepository.EventQuery(severity,
                eventType == null || eventType.isBlank() ? null : eventType.trim().toUpperCase(),
                sourceIp, blankToNull(ip), blankToNull(userName), blankToNull(sourceHost), from, to, cursor, limit));
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    /**
     * Attack graph (Phase 5): entities linked by events to the seeds, {@code hops} 1-2 deep.
     * Seeds are {@code ip}, {@code user} and {@code host} parameters (repeatable, 1-20 in all).
     */
    @GetMapping("/graph")
    public EventGraphRepository.Graph graph(
            @RequestParam(required = false) List<@IpAddress String> ip,
            @RequestParam(required = false) List<@Size(max = 128) String> user,
            @RequestParam(required = false) List<@Size(max = 128) String> host,
            @RequestParam @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @RequestParam(defaultValue = "1") @Min(1) @Max(2) int hops,
            @RequestParam(defaultValue = "150") @Min(10) @Max(400) int maxEdges) {
        java.util.LinkedHashSet<String> seeds = new java.util.LinkedHashSet<>();
        addSeeds(seeds, "ip", ip);
        addSeeds(seeds, "user", user);
        addSeeds(seeds, "host", host);
        if (seeds.isEmpty() || seeds.size() > 20) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Give 1 to 20 seeds (ip, user or host)");
        }
        Instant end = to == null ? Instant.now() : to;
        if (!from.isBefore(end) || java.time.Duration.between(from, end).toDays() > 30) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "from must be before to, at most 30 days apart");
        }
        return graphs.expand(seeds, from, end, hops, maxEdges);
    }

    /** UEBA (Phase 5): users active in the last {@code hours} (1-168), scored against {@code baselineDays} (7-60). */
    @GetMapping("/ueba/users")
    public UebaService.Ranking uebaRanking(@RequestParam(defaultValue = "24") @Min(1) @Max(168) int hours,
                                           @RequestParam(defaultValue = "30") @Min(7) @Max(60) int baselineDays) {
        return ueba.cachedRank(java.time.Duration.ofHours(hours), java.time.Duration.ofDays(baselineDays));
    }

    @GetMapping("/ueba/users/{user}")
    public UebaService.UserProfile uebaUser(@PathVariable @Size(max = 128) String user,
                                            @RequestParam(defaultValue = "24") @Min(1) @Max(168) int hours,
                                            @RequestParam(defaultValue = "30") @Min(7) @Max(60) int baselineDays) {
        return ueba.profile(user, Instant.now(), java.time.Duration.ofHours(hours), java.time.Duration.ofDays(baselineDays));
    }

    private static void addSeeds(java.util.Set<String> seeds, String kind, List<String> values) {
        if (values != null) {
            values.stream().filter(v -> v != null && !v.isBlank()).forEach(v -> seeds.add(kind + ":" + v.trim()));
        }
    }

    @GetMapping("/{id}")
    public SecurityEvent byId(@PathVariable @Size(max = 64) String id) {
        return events.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Event not found"));
    }

    @PostMapping
    public ResponseEntity<SecurityEvent> ingest(@Valid @RequestBody IngestEventRequest request,
                                                @AuthenticationPrincipal Jwt jwt) {
        SecurityEvent created = ingestService.ingest(request, clientId(jwt));
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PostMapping("/batch")
    public ResponseEntity<List<SecurityEvent>> ingestBatch(@RequestBody List<@Valid IngestEventRequest> requests,
                                                           @AuthenticationPrincipal Jwt jwt) {
        if (requests == null || requests.isEmpty() || requests.size() > MAX_BATCH_SIZE) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Batch must contain between 1 and " + MAX_BATCH_SIZE + " events");
        }
        return ResponseEntity.status(HttpStatus.CREATED).body(ingestService.ingestBatch(requests, clientId(jwt)));
    }

    /** Idempotency keys are scoped per authenticated caller (Keycloak subject). */
    private static String clientId(Jwt jwt) {
        return jwt == null ? "anonymous" : jwt.getSubject();
    }
}
