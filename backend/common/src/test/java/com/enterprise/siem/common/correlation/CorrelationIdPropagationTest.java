package com.enterprise.siem.common.correlation;

import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.boot.SpringApplication;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/** F4: the correlation ID moves HTTP → MDC → Kafka header → MDC, and never leaks between requests. */
class CorrelationIdPropagationTest {
    private static final String ID = "corr-12345678";

    @AfterEach
    void clear() {
        MDC.clear();
    }

    private static String inFilter(String header, MockHttpServletResponse response) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/alerts");
        if (header != null) {
            request.addHeader(CorrelationId.HTTP_HEADER, header);
        }
        AtomicReference<String> seen = new AtomicReference<>();
        new CorrelationIdFilter().doFilter(request, response, new MockFilterChain() {
            @Override
            public void doFilter(jakarta.servlet.ServletRequest req, jakarta.servlet.ServletResponse res) {
                seen.set(MDC.get(CorrelationId.MDC_KEY));
            }
        });
        return seen.get();
    }

    @Test
    void filterUsesTheGatewaysIdAndClearsItAfterwards() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        assertThat(inFilter(ID, response)).isEqualTo(ID);
        assertThat(response.getHeader(CorrelationId.HTTP_HEADER)).isEqualTo(ID);
        assertThat(MDC.get(CorrelationId.MDC_KEY)).isNull();
    }

    @Test
    void filterReplacesMissingOrUnsafeIds() throws Exception {
        String forged = "abc\n2026-12-12 INFO forged log line";
        String replaced = inFilter(forged, new MockHttpServletResponse());
        assertThat(replaced).isNotEqualTo(forged).matches("[0-9a-f-]{36}");
        assertThat(inFilter(null, new MockHttpServletResponse())).matches("[0-9a-f-]{36}");
    }

    @Test
    void producerInterceptorCopiesTheCallersIdWithoutOverwriting() {
        CorrelationIdProducerInterceptor interceptor = new CorrelationIdProducerInterceptor();
        ProducerRecord<Object, Object> none = interceptor.onSend(new ProducerRecord<>("t", "k", "v"));
        assertThat(none.headers().lastHeader(CorrelationId.KAFKA_HEADER)).isNull();

        MDC.put(CorrelationId.MDC_KEY, ID);
        ProducerRecord<Object, Object> tagged = interceptor.onSend(new ProducerRecord<>("t", "k", "v"));
        assertThat(CorrelationId.from(tagged.headers())).contains(ID);

        ProducerRecord<Object, Object> upstream = new ProducerRecord<>("t", "k", "v");
        upstream.headers().add(CorrelationId.KAFKA_HEADER, "upstream-0001".getBytes(StandardCharsets.UTF_8));
        assertThat(CorrelationId.from(interceptor.onSend(upstream).headers())).contains("upstream-0001");
        assertThat(upstream.headers().headers(CorrelationId.KAFKA_HEADER)).hasSize(1);
    }

    @Test
    void recordInterceptorScopesTheIdToOneRecord() {
        CorrelationIdRecordInterceptor interceptor = new CorrelationIdRecordInterceptor();
        ConsumerRecord<Object, Object> tagged = new ConsumerRecord<>("t", 0, 0, "k", "v");
        tagged.headers().add(CorrelationId.KAFKA_HEADER, ID.getBytes(StandardCharsets.UTF_8));

        interceptor.intercept(tagged, null);
        assertThat(MDC.get(CorrelationId.MDC_KEY)).isEqualTo(ID);
        interceptor.afterRecord(tagged, null);
        assertThat(MDC.get(CorrelationId.MDC_KEY)).isNull();

        // A record without an ID must not inherit the previous record's, even if afterRecord was skipped.
        interceptor.intercept(tagged, null);
        interceptor.intercept(new ConsumerRecord<>("t", 0, 1, "k", "v"), null);
        assertThat(MDC.get(CorrelationId.MDC_KEY)).isNull();
    }

    @Test
    void loggingDefaultIsOverridable() {
        MockEnvironment environment = new MockEnvironment().withProperty("logging.pattern.correlation", "custom");
        new SiemLoggingDefaults().postProcessEnvironment(environment, new SpringApplication());
        assertThat(environment.getProperty("logging.pattern.correlation")).isEqualTo("custom");

        MockEnvironment plain = new MockEnvironment();
        new SiemLoggingDefaults().postProcessEnvironment(plain, new SpringApplication());
        assertThat(plain.getProperty("logging.pattern.correlation")).isEqualTo("[%X{correlationId:-}] ");
    }
}
