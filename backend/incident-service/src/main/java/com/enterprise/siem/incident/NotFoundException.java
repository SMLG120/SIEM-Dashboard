package com.enterprise.siem.incident;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** 404 with the message as the problem detail (a plain {@code @ResponseStatus} exception would drop it). */
public class NotFoundException extends ResponseStatusException {
    public NotFoundException(String message) {
        super(HttpStatus.NOT_FOUND, message);
    }
}
