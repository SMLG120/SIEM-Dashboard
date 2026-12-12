package com.enterprise.siem.common.correlation;

import jakarta.servlet.DispatcherType;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.kafka.autoconfigure.DefaultKafkaProducerFactoryCustomizer;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.kafka.listener.RecordInterceptor;

import java.util.Map;

/** Wires {@link CorrelationId} propagation into every service: HTTP in, Kafka out, Kafka in (F4). */
@AutoConfiguration
public class SiemCorrelationAutoConfiguration {

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "jakarta.servlet.Filter")
    static class Servlet {
        @Bean
        FilterRegistrationBean<CorrelationIdFilter> siemCorrelationIdFilter() {
            FilterRegistrationBean<CorrelationIdFilter> registration = new FilterRegistrationBean<>(new CorrelationIdFilter());
            registration.setOrder(Ordered.HIGHEST_PRECEDENCE); // before anything that logs
            registration.setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.ASYNC, DispatcherType.ERROR);
            registration.addUrlPatterns("/*");
            return registration;
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = {"org.springframework.kafka.listener.RecordInterceptor",
            "org.springframework.boot.kafka.autoconfigure.DefaultKafkaProducerFactoryCustomizer"})
    static class Kafka {
        @Bean
        DefaultKafkaProducerFactoryCustomizer siemCorrelationProducerCustomizer() {
            return factory -> factory.updateConfigs(Map.of(ProducerConfig.INTERCEPTOR_CLASSES_CONFIG,
                    CorrelationIdProducerInterceptor.class.getName()));
        }

        @Bean
        @ConditionalOnMissingBean(RecordInterceptor.class)
        RecordInterceptor<Object, Object> siemCorrelationRecordInterceptor() {
            return new CorrelationIdRecordInterceptor();
        }
    }
}
