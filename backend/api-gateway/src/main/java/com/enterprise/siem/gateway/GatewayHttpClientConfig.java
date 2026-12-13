package com.enterprise.siem.gateway;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.config.HttpClientCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;

/**
 * Bounds how long the gateway trusts a resolved backend address.
 *
 * <p>When Compose recreates a service it can come back on a different container IP. The gateway's
 * HTTP client (Reactor Netty) caches DNS answers, so it kept dialling the old address: in the Phase 5
 * verification every alert route returned 503 for about two minutes after alert-service was recreated,
 * although the service was healthy. A short maximum TTL makes the gateway follow the new address within
 * seconds. The cost is one lookup against Docker's local resolver every few seconds per backend.
 */
@Configuration
public class GatewayHttpClientConfig {

    @Bean
    HttpClientCustomizer shortDnsCache(@Value("${siem.gateway.dns-cache-max-ttl:5s}") Duration maxTtl) {
        return httpClient -> httpClient.resolver(spec -> spec
                .cacheMaxTimeToLive(maxTtl)
                .cacheNegativeTimeToLive(Duration.ofSeconds(1)));
    }
}
