package org.pteri.sdk;

import java.time.Duration;

/** Optional settings for {@link Pteri#signEnvelope}. */
public final class SignOptions {
    Duration ttl = Duration.ofSeconds(60);
    String audience;
    String nonce;
    Long nowMs;

    /** Lifetime, up to 300 seconds. Default 60 seconds. */
    public SignOptions ttl(Duration ttl) {
        this.ttl = ttl;
        return this;
    }

    /** The service this is meant for, e.g. "api.example.com". */
    public SignOptions audience(String audience) {
        this.audience = audience;
        return this;
    }

    /** Replace the random unique ID. Tests only. */
    public SignOptions nonce(String nonce) {
        this.nonce = nonce;
        return this;
    }

    /** Replace the clock, in Unix milliseconds. Tests only. */
    public SignOptions nowMs(long nowMs) {
        this.nowMs = nowMs;
        return this;
    }
}
