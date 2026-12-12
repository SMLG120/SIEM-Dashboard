package com.enterprise.siem.common.kafka;

import com.enterprise.siem.common.model.MessageContract;
import org.apache.kafka.common.errors.SerializationException;
import org.apache.kafka.common.header.Headers;
import org.springframework.kafka.support.serializer.JacksonJsonDeserializer;

import java.util.ArrayList;
import java.util.List;

/**
 * {@link JacksonJsonDeserializer} that also checks the {@link MessageContract} of what it read (ADR-010).
 *
 * <p>Configure it as the delegate of Spring's {@code ErrorHandlingDeserializer}
 * ({@code spring.deserializer.value.delegate.class}). A record that breaks its contract then fails here,
 * and the shared error handler sends it to {@code <topic>.DLT} immediately, with its original bytes and
 * the reason in the exception headers, instead of retrying something that can never succeed.
 */
public class ContractValidatingJsonDeserializer<T> extends JacksonJsonDeserializer<T> {

    @Override
    public T deserialize(String topic, Headers headers, byte[] data) {
        return check(topic, super.deserialize(topic, headers, data));
    }

    @Override
    public T deserialize(String topic, byte[] data) {
        return check(topic, super.deserialize(topic, data));
    }

    static <T> T check(String topic, T value) {
        if (value instanceof MessageContract message) {
            String type = value.getClass().getSimpleName();
            List<String> problems = new ArrayList<>(message.contractViolations());
            Integer version = message.schemaVersion();
            if (version == null) {
                problems.add("schemaVersion is required");
            } else {
                SchemaVersions.check(topic, type, version, message.latestSchemaVersion()).ifPresent(problems::add);
            }
            if (!problems.isEmpty()) {
                throw new SerializationException("Record on " + topic + " breaks the " + type + " contract: "
                        + String.join("; ", problems));
            }
        }
        return value;
    }
}
