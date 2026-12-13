package com.enterprise.siem.common.correlation;

import org.apache.kafka.common.header.Header;
import org.apache.kafka.common.header.Headers;
import org.slf4j.MDC;

import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * One ID per request, followed from the HTTP call through Kafka to the alert it produces (F4).
 *
 * <pre>
 *  client ─► gateway ──X-Correlation-Id──► service ──MDC──► logs
 *                                              │
 *                                              └─ Kafka header siem-correlation-id ─► consumer ─MDC─► logs ─► ...
 * </pre>
 *
 * The gateway creates the ID (or keeps a valid one from the client). Each service puts it in the SLF4J
 * MDC under {@value #MDC_KEY}, which adds it to every log line written while handling the request or
 * record, and copies it into the headers of every Kafka record it sends. Outbox rows store it, because
 * the relay sends them later from another thread.
 */
public final class CorrelationId {
    public static final String HTTP_HEADER = "X-Correlation-Id";
    public static final String KAFKA_HEADER = "siem-correlation-id";
    public static final String MDC_KEY = "correlationId";
    /** Also the problem+json member name. */
    public static final String PROPERTY = MDC_KEY;
    /**
     * IDs end up in logs, headers and JSON, so only a bounded, safe token is accepted. Anything else
     * (e.g. a client header containing newlines to forge log lines) is replaced.
     */
    private static final Pattern VALID = Pattern.compile("[A-Za-z0-9._-]{8,64}");

    private CorrelationId() {
    }

    public static boolean isValid(String candidate) {
        return candidate != null && VALID.matcher(candidate).matches();
    }

    public static Optional<String> valid(String candidate) {
        return isValid(candidate) ? Optional.of(candidate) : Optional.empty();
    }

    public static String generate() {
        return UUID.randomUUID().toString();
    }

    /** The ID of the request or record this thread is handling, if any. */
    public static Optional<String> current() {
        return valid(MDC.get(MDC_KEY));
    }

    public static Optional<String> from(Headers headers) {
        Header header = headers == null ? null : headers.lastHeader(KAFKA_HEADER);
        return header == null || header.value() == null
                ? Optional.empty() : valid(new String(header.value(), StandardCharsets.UTF_8));
    }

    /** Adds the ID unless the record already carries one (an ID set upstream wins). */
    public static void addTo(Headers headers, String id) {
        if (isValid(id) && headers.lastHeader(KAFKA_HEADER) == null) {
            headers.add(KAFKA_HEADER, id.getBytes(StandardCharsets.UTF_8));
        }
    }
}
