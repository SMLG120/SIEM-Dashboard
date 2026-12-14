package com.enterprise.siem.alert;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * AI assistant endpoints (Phase 5). Asking needs an analyst role (a POST under /api/alerts); the
 * status is readable by every role so the console can hide the feature when it is off.
 */
@RestController
@RequestMapping("/api/alerts/assistant")
public class AssistantController {
    private final AssistantService assistant;

    public AssistantController(AssistantService assistant) {
        this.assistant = assistant;
    }

    public record AskRequest(
            @NotBlank @Size(max = AssistantService.MAX_QUESTION) String question,
            @Size(max = 128) @Pattern(regexp = "[A-Za-z0-9._:-]*") String alertId) {
    }

    @GetMapping("/status")
    public AssistantService.Status status() {
        return assistant.status();
    }

    @PostMapping("/ask")
    public AssistantService.Answer ask(@Valid @RequestBody AskRequest request, @AuthenticationPrincipal Jwt jwt) {
        String alertId = request.alertId() == null || request.alertId().isBlank() ? null : request.alertId();
        return assistant.ask(AlertController.actor(jwt), request.question().strip(), alertId);
    }

    @ExceptionHandler(AssistantService.DisabledException.class)
    ProblemDetail disabled(AssistantService.DisabledException e) {
        return ProblemDetail.forStatusAndDetail(HttpStatus.SERVICE_UNAVAILABLE, e.getMessage());
    }

    @ExceptionHandler(AssistantService.TooManyRequestsException.class)
    ProblemDetail tooMany(AssistantService.TooManyRequestsException e) {
        return ProblemDetail.forStatusAndDetail(HttpStatus.TOO_MANY_REQUESTS, e.getMessage());
    }

    @ExceptionHandler(AssistantService.UpstreamException.class)
    ProblemDetail upstream(AssistantService.UpstreamException e) {
        return ProblemDetail.forStatusAndDetail(HttpStatus.BAD_GATEWAY, e.getMessage());
    }
}
