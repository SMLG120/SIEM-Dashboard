package com.enterprise.siem.common.web;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Opaque cursor for keyset ("seek") pagination (F9): the sort key of the last row of a page, so the
 * next page is {@code WHERE (key) < (cursor) ORDER BY key DESC LIMIT n}, which an index answers
 * directly. {@code OFFSET n} instead reads and throws away n rows, so deep pages get slower forever.
 *
 * <p>Format: each part base64url-encoded, joined by '.'. Clients must treat it as opaque. It is not
 * signed: a tampered cursor only moves the page position, because its parts are bound as SQL parameters.
 */
public final class KeysetCursor {
    private static final int MAX_LENGTH = 512;
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private KeysetCursor() {
    }

    public static String encode(String... parts) {
        List<String> encoded = new ArrayList<>(parts.length);
        for (String part : parts) {
            encoded.add(ENCODER.encodeToString(part.getBytes(StandardCharsets.UTF_8)));
        }
        return String.join(".", encoded);
    }

    /** @throws IllegalArgumentException if the token is malformed or has the wrong number of parts */
    public static List<String> decode(String token, int expectedParts) {
        if (token == null || token.isEmpty() || token.length() > MAX_LENGTH) {
            throw new IllegalArgumentException("invalid cursor");
        }
        String[] encoded = token.split("\\.", -1);
        if (encoded.length != expectedParts) {
            throw new IllegalArgumentException("invalid cursor");
        }
        List<String> parts = new ArrayList<>(encoded.length);
        for (String part : encoded) {
            try {
                parts.add(new String(DECODER.decode(part), StandardCharsets.UTF_8));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("invalid cursor");
            }
        }
        return parts;
    }
}
