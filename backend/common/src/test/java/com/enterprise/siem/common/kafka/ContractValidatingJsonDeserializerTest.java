package com.enterprise.siem.common.kafka;

import com.enterprise.siem.common.model.SecurityEvent;
import com.enterprise.siem.common.model.SiemAlert;
import io.micrometer.core.instrument.Metrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.apache.kafka.common.errors.SerializationException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.kafka.support.serializer.JacksonJsonDeserializer;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * ADR-010: records are checked against their contract when consumed. A broken record fails in the
 * deserializer, which the ErrorHandlingDeserializer turns into an immediate dead-letter (original
 * bytes kept, no retries). A record from a newer producer is accepted, because fields are only ever
 * added, but it is counted so a mismatched deployment is visible.
 */
class ContractValidatingJsonDeserializerTest {
    private final SimpleMeterRegistry meters = new SimpleMeterRegistry();

    @BeforeEach
    void registry() {
        Metrics.addRegistry(meters);
    }

    @AfterEach
    void cleanup() {
        Metrics.removeRegistry(meters);
    }

    private static <T> ContractValidatingJsonDeserializer<T> deserializer(Class<T> type) {
        ContractValidatingJsonDeserializer<T> deserializer = new ContractValidatingJsonDeserializer<>();
        deserializer.configure(Map.of(
                JacksonJsonDeserializer.VALUE_DEFAULT_TYPE, type.getName(),
                JacksonJsonDeserializer.USE_TYPE_INFO_HEADERS, false,
                JacksonJsonDeserializer.TRUSTED_PACKAGES, "com.enterprise.siem.common.model"), false);
        return deserializer;
    }

    private static byte[] json(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static final String EVENT = """
            {"id":"evt-1","timestamp":"2026-12-12T10:00:00Z","eventType":"LOGIN_FAILURE","severity":"MEDIUM",
             "sourceIp":"203.0.113.5","schemaVersion":%s}""";

    @Test
    void validCurrentEventPasses() {
        SecurityEvent event = deserializer(SecurityEvent.class).deserialize("siem.events", json(EVENT.formatted("2")));
        assertThat(event.id()).isEqualTo("evt-1");
    }

    @Test
    void eventWithoutVersionIsReadAsVersionOne() {
        String legacy = EVENT.formatted("1").replace(",\"schemaVersion\":1", "");
        assertThat(deserializer(SecurityEvent.class).deserialize("siem.events", json(legacy)).schemaVersion()).isEqualTo(1);
    }

    @Test
    void eventMissingARequiredFieldIsRejected() {
        String noTimestamp = EVENT.formatted("2").replace("\"timestamp\":\"2026-12-12T10:00:00Z\",", "");
        assertThatThrownBy(() -> deserializer(SecurityEvent.class).deserialize("siem.events", json(noTimestamp)))
                .isInstanceOf(SerializationException.class)
                .hasMessageContaining("siem.events")
                .hasMessageContaining("timestamp");
    }

    @Test
    void invalidVersionIsRejected() {
        assertThatThrownBy(() -> deserializer(SecurityEvent.class).deserialize("siem.events", json(EVENT.formatted("0"))))
                .isInstanceOf(SerializationException.class)
                .hasMessageContaining("schemaVersion");
    }

    @Test
    void newerVersionIsAcceptedAndCounted() {
        SecurityEvent event = deserializer(SecurityEvent.class).deserialize("siem.events", json(EVENT.formatted("7")));
        assertThat(event.schemaVersion()).isEqualTo(7);
        assertThat(meters.get("siem_kafka_newer_schema_records_total").tag("topic", "siem.events")
                .tag("type", "SecurityEvent").counter().count()).isEqualTo(1.0);
    }

    @Test
    void alertMissingItsRuleIsRejected() {
        String alert = """
                {"id":"alert-1","createdAt":"2026-12-12T10:00:00Z","severity":"HIGH","status":"OPEN","schemaVersion":2}""";
        assertThatThrownBy(() -> deserializer(SiemAlert.class).deserialize("siem.alerts", json(alert)))
                .isInstanceOf(SerializationException.class)
                .hasMessageContaining("ruleId");
    }

    @Test
    void contractFieldsAreNotWrittenToJson() throws Exception {
        String written = new tools.jackson.databind.json.JsonMapper().writeValueAsString(
                deserializer(SecurityEvent.class).deserialize("siem.events", json(EVENT.formatted("2"))));
        assertThat(written).doesNotContain("contractViolations").doesNotContain("latestSchemaVersion");
    }
}
