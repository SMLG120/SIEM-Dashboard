package com.enterprise.siem.gateway;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.reactive.server.WebTestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;

/** F5: gateway-generated errors use the same RFC 9457 problem+json shape as the services. */
@SpringBootTest(properties = "ALERT_SERVICE_URL=http://127.0.0.1:9")
@AutoConfigureWebTestClient
class GatewayErrorResponseTest {

    @Autowired
    WebTestClient client;

    private WebTestClient analyst() {
        return client.mutateWith(mockJwt().authorities(new SimpleGrantedAuthority("ROLE_VIEWER")));
    }

    @Test
    void unknownRouteIsAProblem() {
        String body = analyst().get().uri("/api/nope").header("X-Correlation-Id", "corr-12345678").exchange()
                .expectStatus().isNotFound()
                .expectHeader().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody(String.class).returnResult().getResponseBody();
        assertThat(body).contains("\"status\":404").contains("\"instance\":\"/api/nope\"")
                .contains("\"correlationId\":\"corr-12345678\"")
                .doesNotContain("timestamp").doesNotContain("requestId");
    }

    @Test
    void unreachableServiceIsAProblemWithoutInternals() {
        String body = analyst().get().uri("/api/alerts").exchange()
                .expectStatus().isEqualTo(503) // the service is down, not the gateway broken
                .expectHeader().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody(String.class).returnResult().getResponseBody();
        assertThat(body).doesNotContain("127.0.0.1").doesNotContain("Connection refused")
                .doesNotContain("Exception").doesNotContain("timestamp");
    }
}
