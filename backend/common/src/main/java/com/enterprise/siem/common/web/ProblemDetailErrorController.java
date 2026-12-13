package com.enterprise.siem.common.web;

import com.enterprise.siem.common.correlation.CorrelationId;
import com.enterprise.siem.common.correlation.CorrelationIdFilter;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.webmvc.error.ErrorController;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;

/**
 * Renders the servlet {@code /error} fallback as RFC 9457 problem+json (F5), replacing Spring Boot's
 * {@code BasicErrorController} and its legacy {@code timestamp/error/path} body.
 *
 * <p>Errors reach {@code /error} when no {@code @ExceptionHandler} produced a response: an unexpected
 * exception, an exception annotated with {@code @ResponseStatus}, or a {@code response.sendError(...)}.
 * Errors that Spring MVC already handles ({@code ResponseStatusException}, validation, malformed bodies)
 * are rendered as problem details by {@code spring.mvc.problemdetails.enabled} and never come here.
 *
 * <p>Detail policy: a 5xx never carries the exception message (it can contain SQL, hostnames or
 * credentials); the full exception is logged by the container instead. A 4xx carries the reason given
 * to {@code sendError}, which application code wrote for the client.
 */
@RestController
@RequestMapping("${server.error.path:${error.path:/error}}")
public class ProblemDetailErrorController implements ErrorController {

    @RequestMapping
    public ResponseEntity<ProblemDetail> error(HttpServletRequest request) {
        HttpStatusCode status = status(request);
        ProblemDetail problem = ProblemDetail.forStatus(status);
        problem.setDetail(detail(request, status));
        Object path = request.getAttribute(RequestDispatcher.ERROR_REQUEST_URI);
        if (path instanceof String uri && !uri.isBlank()) {
            problem.setInstance(URI.create(uri.replace(" ", "%20")));
        }
        Object id = request.getAttribute(CorrelationIdFilter.ATTRIBUTE);
        if (id instanceof String correlationId && CorrelationId.isValid(correlationId)) {
            problem.setProperty(CorrelationId.PROPERTY, correlationId);
        }
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_PROBLEM_JSON).body(problem);
    }

    private static HttpStatusCode status(HttpServletRequest request) {
        Object code = request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE);
        if (code instanceof Integer value && value >= 400 && value <= 599) {
            return HttpStatusCode.valueOf(value);
        }
        return HttpStatus.INTERNAL_SERVER_ERROR;
    }

    private static String detail(HttpServletRequest request, HttpStatusCode status) {
        Object message = request.getAttribute(RequestDispatcher.ERROR_MESSAGE);
        boolean fromException = request.getAttribute(RequestDispatcher.ERROR_EXCEPTION) != null;
        if (status.is4xxClientError() && !fromException && message instanceof String reason && !reason.isBlank()) {
            return reason;
        }
        return null; // the title (e.g. "Internal Server Error") says enough
    }
}
