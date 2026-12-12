package com.enterprise.siem.gateway;

import com.enterprise.siem.common.correlation.CorrelationId;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.server.reactive.ServerHttpRequest;


@SpringBootApplication
public class ApiGatewayApplication {

    public static void main(String[] args) {
        SpringApplication.run(ApiGatewayApplication.class, args);
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    GlobalFilter correlationIdFilter() {
        return (exchange, chain) -> {
            String correlationId = exchange.getRequest()
                    .getHeaders()
                    .getFirst(CorrelationId.HTTP_HEADER);
            // Client-supplied IDs are echoed into logs and headers: accept only a safe, bounded token.
            if (!CorrelationId.isValid(correlationId)) {
                correlationId = CorrelationId.generate();
            }

            ServerHttpRequest request = exchange.getRequest()
                    .mutate()
                    .header(CorrelationId.HTTP_HEADER, correlationId)
                    .build();
            // Set at commit time so error responses (which rebuild headers) still carry the ID.
            String id = correlationId;
            exchange.getResponse().beforeCommit(() -> {
                exchange.getResponse().getHeaders().set(CorrelationId.HTTP_HEADER, id);
                return reactor.core.publisher.Mono.empty();
            });
            return chain.filter(exchange.mutate().request(request).build());
        };
    }
}

