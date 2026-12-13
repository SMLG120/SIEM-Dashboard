package com.enterprise.siem.common.web;

import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * F5: every error a servlet service returns is RFC 9457 problem+json, including those that reach the
 * {@code /error} fallback (unexpected exceptions, {@code @ResponseStatus} exceptions, {@code sendError}),
 * which Spring Boot otherwise renders in its legacy {@code timestamp/error/path} shape. A 500 never
 * echoes the exception message.
 */
@SpringBootTest(classes = ProblemDetailErrorControllerTest.App.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "spring.mvc.problemdetails.enabled=true")
class ProblemDetailErrorControllerTest {

    @LocalServerPort
    int port;

    private HttpResponse<String> get(String path) throws Exception {
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("X-Correlation-Id", "corr-12345678").build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String contentType(HttpResponse<?> response) {
        return response.headers().firstValue("Content-Type").orElse("");
    }

    @Test
    void unexpectedExceptionIsAProblemWithoutItsMessage() throws Exception {
        HttpResponse<String> response = get("/boom");
        assertThat(response.statusCode()).isEqualTo(500);
        assertThat(contentType(response)).startsWith("application/problem+json");
        assertThat(response.body()).contains("\"title\":\"Internal Server Error\"")
                .contains("\"instance\":\"/boom\"")
                .contains("\"correlationId\":\"corr-12345678\"")
                .doesNotContain("db-password-42").doesNotContain("IllegalStateException").doesNotContain("timestamp");
    }

    @Test
    void responseStatusAnnotatedExceptionIsAProblem() throws Exception {
        HttpResponse<String> response = get("/missing");
        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(contentType(response)).startsWith("application/problem+json");
        assertThat(response.body()).contains("\"status\":404").doesNotContain("timestamp");
    }

    @Test
    void sendErrorReasonBecomesTheDetail() throws Exception {
        HttpResponse<String> response = get("/conflict");
        assertThat(response.statusCode()).isEqualTo(409);
        assertThat(contentType(response)).startsWith("application/problem+json");
        assertThat(response.body()).contains("\"detail\":\"Already resolved\"");
    }

    @Test
    void handledResponseStatusExceptionKeepsItsDetail() throws Exception {
        HttpResponse<String> response = get("/thing");
        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(contentType(response)).startsWith("application/problem+json");
        assertThat(response.body()).contains("\"detail\":\"Thing not found\"")
                // Rendered by Spring MVC's own handler, not the /error controller: still gets the ID.
                .contains("\"correlationId\":\"corr-12345678\"");
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @Import(TestController.class)
    static class App {
    }

    @ResponseStatus(HttpStatus.NOT_FOUND)
    static class MissingException extends RuntimeException {
    }

    @RestController
    static class TestController {
        @GetMapping("/boom")
        String boom() {
            throw new IllegalStateException("connection failed for user siem with db-password-42");
        }

        @GetMapping("/missing")
        String missing() {
            throw new MissingException();
        }

        @GetMapping("/conflict")
        void conflict(HttpServletResponse response) throws IOException {
            response.sendError(409, "Already resolved");
        }

        @GetMapping("/thing")
        String thing() {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Thing not found");
        }
    }
}
