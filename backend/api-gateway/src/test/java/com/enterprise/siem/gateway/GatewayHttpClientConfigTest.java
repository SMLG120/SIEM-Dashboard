package com.enterprise.siem.gateway;

import org.junit.jupiter.api.Test;
import reactor.netty.http.client.HttpClient;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

class GatewayHttpClientConfigTest {

    @Test
    void customizerSwitchesToABoundedDnsCache() {
        HttpClient base = HttpClient.create();
        HttpClient customized = new GatewayHttpClientConfig().shortDnsCache(Duration.ofSeconds(5)).customize(base);

        // A resolver spec replaces the client's default resolver with Netty's caching DNS resolver, built
        // with the TTL cap. (The cap itself is not exposed; the Phase 5 verification measured its effect.)
        assertThat(customized.configuration().resolver()).isNotNull()
                .isNotSameAs(base.configuration().resolver())
                .isNotInstanceOf(io.netty.resolver.DefaultAddressResolverGroup.class);
    }
}
