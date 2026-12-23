package org.pteri.sdk;

import java.util.regex.Pattern;

/** The part of an envelope that is signed. */
public final class Envelope {
    static final long MAX_SAFE_INTEGER = (1L << 53) - 1;
    private static final Pattern NONCE = Pattern.compile("[A-Za-z0-9_-]{16,128}");

    private final String payload;
    private final String nonce;
    private final long timestamp;
    private final long expiresAt;
    private final String audience;

    Envelope(String payload, String nonce, long timestamp, long expiresAt, String audience) {
        if (payload == null) throw new IllegalArgumentException("payload must not be null");
        if (nonce == null || !NONCE.matcher(nonce).matches()) {
            throw new IllegalArgumentException("nonce must be 16-128 base64url characters");
        }
        if (timestamp < 0 || timestamp > MAX_SAFE_INTEGER) {
            throw new IllegalArgumentException("timestamp must be a non-negative integer (ms)");
        }
        if (expiresAt <= timestamp || expiresAt > MAX_SAFE_INTEGER) {
            throw new IllegalArgumentException("expiresAt must be after timestamp");
        }
        if (audience != null && (audience.isEmpty() || audience.length() > 256)) {
            throw new IllegalArgumentException("audience must be 1-256 characters");
        }
        this.payload = payload;
        this.nonce = nonce;
        this.timestamp = timestamp;
        this.expiresAt = expiresAt;
        this.audience = audience;
    }

    /** The attested text, often JSON. */
    public String payload() {
        return payload;
    }

    /** Unique ID of this envelope. */
    public String nonce() {
        return nonce;
    }

    /** Issued at, Unix milliseconds. */
    public long timestamp() {
        return timestamp;
    }

    /** Expiry, Unix milliseconds. */
    public long expiresAt() {
        return expiresAt;
    }

    /** The service this is meant for, or null. */
    public String audience() {
        return audience;
    }

    /** The exact JSON that is signed: fixed key order, no whitespace. */
    public String toCanonicalJson() {
        return "{\"v\":1"
                + (audience == null ? "" : ",\"audience\":" + Json.quote(audience))
                + ",\"nonce\":" + Json.quote(nonce)
                + ",\"timestamp\":" + timestamp
                + ",\"expiresAt\":" + expiresAt
                + ",\"payload\":" + Json.quote(payload) + "}";
    }
}
