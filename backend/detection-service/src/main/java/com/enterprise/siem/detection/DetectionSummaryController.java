package com.enterprise.siem.detection;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/detection")
public class DetectionSummaryController {
    private final DetectionMetrics metrics;
    private final DetectionRuleRepository ruleRepository;

    public DetectionSummaryController(
            DetectionMetrics metrics,
            DetectionRuleRepository ruleRepository
    ) {
        this.metrics = metrics;
        this.ruleRepository = ruleRepository;
    }

    /**
     * Counters are cumulative since this detection instance started (Micrometer counters can't reset);
     * persisted totals, and the alerts themselves, come from the alert service. (Recent alerts used to be
     * served from an in-memory list here, which differed per instance and emptied on restart: F14.)
     */
    public record DetectionSummary(
            long eventsEvaluated,
            long alertsGenerated,
            long rulesEnabled,
            long rulesTotal,
            java.util.Map<String, Long> alertsByRule,
            double detectionLatencyMeanMs,
            double detectionLatencyP95Ms
    ) {
    }

    @GetMapping("/summary")
    public DetectionSummary summary() {
        return new DetectionSummary(
                metrics.eventsEvaluated(),
                metrics.alertsGenerated(),
                ruleRepository.enabled().size(),
                ruleRepository.all().size(),
                metrics.alertsByRule(),
                metrics.latencyMeanMillis(),
                metrics.latencyP95Millis()
        );
    }
}
