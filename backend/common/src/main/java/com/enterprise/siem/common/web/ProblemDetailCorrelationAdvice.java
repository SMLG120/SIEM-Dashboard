package com.enterprise.siem.common.web;

import com.enterprise.siem.common.correlation.CorrelationId;
import org.springframework.core.MethodParameter;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice;

/**
 * Adds {@code correlationId} to problem+json bodies that Spring MVC renders itself (a thrown
 * {@code ResponseStatusException}, validation errors, unreadable bodies), so every error a client
 * sees can be matched to the server's log lines, not only those that reach {@code /error}.
 */
@RestControllerAdvice
public class ProblemDetailCorrelationAdvice implements ResponseBodyAdvice<Object> {
    @Override
    public boolean supports(MethodParameter returnType, Class<? extends HttpMessageConverter<?>> converterType) {
        return true;
    }

    @Override
    public Object beforeBodyWrite(Object body, MethodParameter returnType, MediaType contentType,
                                  Class<? extends HttpMessageConverter<?>> converterType,
                                  ServerHttpRequest request, ServerHttpResponse response) {
        if (body instanceof ProblemDetail problem
                && (problem.getProperties() == null || !problem.getProperties().containsKey(CorrelationId.PROPERTY))) {
            CorrelationId.current().ifPresent(id -> problem.setProperty(CorrelationId.PROPERTY, id));
        }
        return body;
    }
}
