package com.enterprise.siem.common.web;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.webmvc.autoconfigure.error.ErrorMvcAutoConfiguration;
import org.springframework.boot.webmvc.error.ErrorController;
import org.springframework.context.annotation.Bean;

/**
 * One error format for every servlet service (F5). Runs before Boot's error auto-configuration, whose
 * {@code BasicErrorController} backs off when an {@link ErrorController} bean already exists.
 */
@AutoConfiguration(before = ErrorMvcAutoConfiguration.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(ErrorController.class)
public class SiemErrorAutoConfiguration {
    @Bean
    @ConditionalOnMissingBean(ErrorController.class)
    ProblemDetailErrorController siemProblemDetailErrorController() {
        return new ProblemDetailErrorController();
    }

    @Bean
    ProblemDetailCorrelationAdvice siemProblemDetailCorrelationAdvice() {
        return new ProblemDetailCorrelationAdvice();
    }
}
