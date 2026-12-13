package com.enterprise.siem.alert;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;

@Configuration(proxyBeanMethods = false)
public class SummaryCacheConfig {
    /** {@code siem.alerts.summary-cache.ttl=0} turns caching off. */
    @Bean
    SummaryCache alertSummaryCache(@Value("${siem.alerts.summary-cache.ttl:5s}") Duration ttl,
                                   @Value("${siem.alerts.summary-cache.jitter:1s}") Duration jitter,
                                   ObjectProvider<MeterRegistry> meters) {
        return new InProcessSummaryCache(ttl, jitter, meters.getIfAvailable(SimpleMeterRegistry::new));
    }
}
