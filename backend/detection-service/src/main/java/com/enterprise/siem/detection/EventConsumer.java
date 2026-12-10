package com.enterprise.siem.detection;

import com.enterprise.siem.common.kafka.NonRetryableRecordException;
import com.enterprise.siem.common.model.SecurityEvent;
import com.enterprise.siem.common.model.SiemAlert;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.SendResult;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Stage 1 of detection (ADR-007): stateless, so any number of instances can share {@code siem.events}.
 *
 * <ul>
 *   <li>SINGLE rules need no memory: a matching event becomes an alert on {@code siem.alerts}.</li>
 *   <li>THRESHOLD and SEQUENCE rules need to count across events. Counting here would be wrong as soon
 *   as two instances (or a restart) split a group's events, so this stage only publishes a
 *   {@link CorrelationHit} to {@code siem.detection.hits}, keyed by rule and group. The stateful stage
 *   ({@link CorrelationTopology}) receives all hits of a group in one place.</li>
 * </ul>
 *
 * <p>Delivery: all records for one event are sent, then the listener waits for the broker to
 * acknowledge every one. If a send fails, the exception propagates, the offset is <em>not</em>
 * committed, and the shared error handler retries and then dead-letters the event to
 * {@code siem.events.DLT}. Re-sending is harmless: alert IDs are deterministic and the correlation
 * stage ignores an event it already counted.
 */
@Component
public class EventConsumer {
    private static final Logger log = LoggerFactory.getLogger(EventConsumer.class);
    public static final String EVENTS_TOPIC = "siem.events";
    public static final String ALERTS_TOPIC = "siem.alerts";

    private final DetectionRuleRepository ruleRepository;
    private final DetectionEngine engine;
    private final DetectionMetrics metrics;
    private final RecentAlertStore recentAlerts;
    private final KafkaTemplate<String, Object> kafkaTemplate;
    private final Duration sendTimeout;

    public EventConsumer(
            DetectionRuleRepository ruleRepository,
            DetectionEngine engine,
            DetectionMetrics metrics,
            RecentAlertStore recentAlerts,
            KafkaTemplate<String, Object> kafkaTemplate,
            @Value("${siem.detection.send-timeout:10s}") Duration sendTimeout
    ) {
        this.ruleRepository = ruleRepository;
        this.engine = engine;
        this.metrics = metrics;
        this.recentAlerts = recentAlerts;
        this.kafkaTemplate = kafkaTemplate;
        this.sendTimeout = sendTimeout;
    }

    @KafkaListener(topics = EVENTS_TOPIC, groupId = "detection-service")
    public void onEvent(SecurityEvent event) {
        if (event == null || event.id() == null || event.eventType() == null || event.severity() == null) {
            throw new NonRetryableRecordException("event is missing id, eventType or severity");
        }
        metrics.incrementEvaluated();
        List<CompletableFuture<SendResult<String, Object>>> sends = new ArrayList<>();
        List<SiemAlert> alerts = new ArrayList<>();
        for (DetectionRule rule : ruleRepository.enabled()) {
            if (rule.type() == RuleType.SINGLE) {
                engine.evaluateSingle(event, rule).ifPresent(alert -> {
                    sends.add(kafkaTemplate.send(ALERTS_TOPIC, alert.id(), alert));
                    alerts.add(alert);
                    log.info("Rule {} v{} matched event {} -> alert {}", rule.id(), rule.version(), event.id(), alert.id());
                });
            } else {
                engine.extract(event, rule).ifPresent(hit ->
                        sends.add(kafkaTemplate.send(CorrelationTopology.HITS_TOPIC, hit.key(), hit)));
            }
        }
        awaitAll(sends, event);
        // Only after the broker has the alerts: these feed the dashboard and metrics.
        for (SiemAlert alert : alerts) {
            recentAlerts.add(alert);
            metrics.alertGenerated(alert, event);
        }
    }

    /** Sends were issued together (the producer batches them); wait for every acknowledgement. */
    private void awaitAll(List<CompletableFuture<SendResult<String, Object>>> sends, SecurityEvent event) {
        try {
            CompletableFuture.allOf(sends.toArray(CompletableFuture[]::new))
                    .get(sendTimeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while publishing detection output for event " + event.id(), e);
        } catch (ExecutionException | TimeoutException e) {
            throw new IllegalStateException("Failed to publish detection output for event " + event.id() + ": "
                    + e.getMessage(), e);
        }
    }
}
