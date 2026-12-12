package com.enterprise.siem.common.correlation;

import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

import java.util.Map;

/**
 * Lowest-priority logging defaults for every service, so the correlation ID appears in plain-text
 * logs without repeating the setting in nine {@code application.yml} files. Structured JSON logs
 * (ECS, chosen per environment with {@code LOGGING_STRUCTURED_FORMAT_CONSOLE=ecs}) include every MDC
 * entry on their own. Any service or environment can override either setting.
 */
public class SiemLoggingDefaults implements EnvironmentPostProcessor {
    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        environment.getPropertySources().addLast(new MapPropertySource("siemLoggingDefaults",
                Map.of("logging.pattern.correlation", "[%X{" + CorrelationId.MDC_KEY + ":-}] ")));
    }
}
