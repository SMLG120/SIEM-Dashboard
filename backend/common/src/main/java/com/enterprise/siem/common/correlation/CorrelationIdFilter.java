package com.enterprise.siem.common.correlation;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Puts the request's correlation ID in the MDC for the duration of the request and echoes it in the
 * response. Requests that bypass the gateway (service-to-service, health probes) get a fresh ID.
 * Also runs for the {@code /error} dispatch, reusing the original request's ID.
 */
public class CorrelationIdFilter extends OncePerRequestFilter {
    /** Request attribute holding the ID, so the error dispatch sees the same one. */
    public static final String ATTRIBUTE = CorrelationIdFilter.class.getName() + ".id";

    @Override
    protected boolean shouldNotFilterErrorDispatch() {
        return false;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String id = request.getAttribute(ATTRIBUTE) instanceof String existing ? existing
                : CorrelationId.valid(request.getHeader(CorrelationId.HTTP_HEADER)).orElseGet(CorrelationId::generate);
        request.setAttribute(ATTRIBUTE, id);
        if (request.getDispatcherType() != DispatcherType.ERROR) {
            response.setHeader(CorrelationId.HTTP_HEADER, id);
        }
        String previous = MDC.get(CorrelationId.MDC_KEY);
        MDC.put(CorrelationId.MDC_KEY, id);
        try {
            chain.doFilter(request, response);
        } finally {
            if (previous == null) {
                MDC.remove(CorrelationId.MDC_KEY);
            } else {
                MDC.put(CorrelationId.MDC_KEY, previous);
            }
        }
    }
}
