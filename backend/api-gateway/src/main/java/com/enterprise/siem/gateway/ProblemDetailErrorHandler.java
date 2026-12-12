package com.enterprise.siem.gateway;

import com.enterprise.siem.common.correlation.CorrelationId;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.webflux.error.ErrorWebExceptionHandler;
import org.springframework.core.annotation.MergedAnnotation;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;

/**
 * Gateway errors as RFC 9457 problem+json (F5), the same shape as the servlet services' errors.
 * Replaces Boot's default WebFlux error handler, which backs off when another
 * {@link ErrorWebExceptionHandler} bean exists.
 *
 * <p>Same detail policy as {@code ProblemDetailErrorController}: a 4xx keeps the reason the code gave
 * it; a 5xx (e.g. a downstream service refusing connections) says nothing about the cause, which is
 * logged instead, because messages like "Connection refused: alert-service/10.0.3.7:8084" map the
 * internal network.
 */
@Component
@Order(-2) // ahead of Boot's handler (-1) in case both are present
class ProblemDetailErrorHandler implements ErrorWebExceptionHandler {
    private static final Logger log = LoggerFactory.getLogger(ProblemDetailErrorHandler.class);

    private final ObjectMapper json;

    ProblemDetailErrorHandler(ObjectMapper json) {
        this.json = json;
    }

    @Override
    public Mono<Void> handle(ServerWebExchange exchange, Throwable error) {
        ServerHttpResponse response = exchange.getResponse();
        if (response.isCommitted()) {
            return Mono.error(error);
        }
        HttpStatusCode status = status(error);
        ProblemDetail problem = ProblemDetail.forStatus(status);
        if (status.is4xxClientError() && error instanceof ErrorResponse handled) {
            problem.setDetail(handled.getBody().getDetail());
        }
        if (status.is5xxServerError()) {
            log.warn("{} {} failed with {}", exchange.getRequest().getMethod(), exchange.getRequest().getPath(),
                    status.value(), error);
        }
        problem.setInstance(URI.create(exchange.getRequest().getPath().value()));
        CorrelationId.valid(exchange.getRequest().getHeaders().getFirst(CorrelationId.HTTP_HEADER))
                .ifPresent(id -> problem.setProperty(CorrelationId.PROPERTY, id));
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_PROBLEM_JSON);
        byte[] body = json.writeValueAsBytes(problem);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(body)));
    }

    private static HttpStatusCode status(Throwable error) {
        if (error instanceof ErrorResponse handled) {
            return handled.getStatusCode();
        }
        MergedAnnotation<ResponseStatus> annotated = MergedAnnotations
                .from(error.getClass(), MergedAnnotations.SearchStrategy.TYPE_HIERARCHY).get(ResponseStatus.class);
        return annotated.isPresent() ? annotated.synthesize().code() : HttpStatus.INTERNAL_SERVER_ERROR;
    }
}
