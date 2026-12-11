package com.enterprise.siem.audit;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;

@RestController
@RequestMapping("/api/audit")
public class AuditController {
    private final AuditRepository repository;
    private final AuditChainVerifier verifier;

    public AuditController(AuditRepository repository, AuditChainVerifier verifier) {
        this.repository = repository;
        this.verifier = verifier;
    }

    /**
     * Recomputes every hash chain (ADR-009) and reports the first broken link of each. Always 200:
     * the body's {@code valid} says whether the log is intact. Reads the whole log, so call it on
     * demand or on a schedule, not on every page view.
     */
    @GetMapping("/verify")
    public AuditChainVerifier.VerificationReport verify() {
        return verifier.verify();
    }

    @GetMapping("/events")
    public List<AuditEntry> events(@RequestParam(required = false) String actor,
                                   @RequestParam(required = false) String resourceType,
                                   @RequestParam(required = false) String resourceId,
                                   @RequestParam(required = false) Instant from,
                                   @RequestParam(defaultValue = "100") int limit) {
        return repository.search(blank(actor), blank(resourceType), blank(resourceId), from,
                Math.min(Math.max(limit, 1), 500));
    }

    private static String blank(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
