package org.pteri.sdk;

/** Result of {@link Pteri#verifyEnvelope}. Check {@link #valid()} first. */
public final class VerifyResult {
    private final Envelope envelope;
    private final String signer;
    private final String reason;

    VerifyResult(Envelope envelope, String signer, String reason) {
        this.envelope = envelope;
        this.signer = signer;
        this.reason = reason;
    }

    public boolean valid() {
        return reason == null;
    }

    /** The verified envelope, or null when not valid. */
    public Envelope envelope() {
        return envelope;
    }

    /** Who signed. When not valid this is only a claim, or null. */
    public String signer() {
        return signer;
    }

    /** Why it was rejected, e.g. "EXPIRED". Null when valid. */
    public String reason() {
        return reason;
    }

    @Override
    public String toString() {
        return (valid() ? "VALID" : reason) + " (signer " + signer + ")";
    }
}
