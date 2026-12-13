package com.enterprise.siem.common.metrics;

import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

import java.util.Map;

/**
 * Lowest-priority metric defaults for every service (V3 Phase 4).
 *
 * <p>HTTP request timers get a few fixed latency buckets (SLO boundaries). Without them Prometheus only
 * receives a count and a sum, which gives an average: no "share of requests under 500 ms", so no latency
 * SLO and no alert on it. Fixed buckets cost one time series per boundary per URI/status, far fewer
 * than a full percentile histogram (~70 buckets).
 */
public class SiemMetricsDefaults implements EnvironmentPostProcessor {
    public static final String HTTP_SLO_BUCKETS = "50ms,100ms,250ms,500ms,1s,2500ms,5s";

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        environment.getPropertySources().addLast(new MapPropertySource("siemMetricsDefaults",
                Map.of("management.metrics.distribution.slo.http.server.requests", HTTP_SLO_BUCKETS)));
    }
}
