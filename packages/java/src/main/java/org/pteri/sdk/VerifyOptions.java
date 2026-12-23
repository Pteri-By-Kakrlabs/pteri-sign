package org.pteri.sdk;

import java.time.Duration;

/** Optional settings for {@link Pteri#verifyEnvelope}. On a server, set audience and nonceStore. */
public final class VerifyOptions {
    String audience;
    String address;
    NonceStore nonceStore;
    Duration clockSkew = Duration.ofSeconds(30);
    Duration maxTtl = Pteri.MAX_TTL;
    Long nowMs;

    /** Require this exact audience. */
    public VerifyOptions audience(String audience) {
        this.audience = audience;
        return this;
    }

    /** Require this signer. */
    public VerifyOptions address(String address) {
        this.address = address;
        return this;
    }

    /** Accept each envelope only once. */
    public VerifyOptions nonceStore(NonceStore nonceStore) {
        this.nonceStore = nonceStore;
        return this;
    }

    /** Allowed clock difference. Default 30 seconds. Also extends acceptance past expiry. */
    public VerifyOptions clockSkew(Duration clockSkew) {
        this.clockSkew = clockSkew;
        return this;
    }

    /** Reject lifetimes longer than this. Default and maximum 300 seconds. */
    public VerifyOptions maxTtl(Duration maxTtl) {
        this.maxTtl = maxTtl;
        return this;
    }

    /** Replace the clock, in Unix milliseconds. Tests only. */
    public VerifyOptions nowMs(long nowMs) {
        this.nowMs = nowMs;
        return this;
    }
}
