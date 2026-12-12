package com.enterprise.siem.common.kafka;

import io.micrometer.core.instrument.Metrics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The one place that decides what a consumer does with a record's {@code schemaVersion} (ADR-010).
 *
 * <ul>
 *   <li>below 1: invalid, the record is rejected;</li>
 *   <li>up to the latest this build knows: normal;</li>
 *   <li>newer: accepted (fields are only ever added), counted in
 *   {@code siem_kafka_newer_schema_records_total{topic,type}} and logged once per topic, type and
 *   version, so a producer deployed ahead of its consumers is visible without flooding the log.</li>
 * </ul>
 */
public final class SchemaVersions {
    private static final Logger log = LoggerFactory.getLogger(SchemaVersions.class);
    private static final Set<String> WARNED = ConcurrentHashMap.newKeySet();

    private SchemaVersions() {
    }

    /** @return a violation message when the version is invalid, otherwise empty. */
    public static Optional<String> check(String topic, String type, int version, int latest) {
        if (version < 1) {
            return Optional.of("schemaVersion must be 1 or higher, got " + version);
        }
        if (version > latest) {
            Metrics.counter("siem_kafka_newer_schema_records_total", "topic", topic, "type", type).increment();
            if (WARNED.add(topic + "|" + type + "|" + version)) {
                log.warn("{} on {} has schemaVersion {}, newer than the {} this build knows; reading the fields it "
                        + "knows. Deploy consumers before producers.", type, topic, version, latest);
            }
        }
        return Optional.empty();
    }
}
