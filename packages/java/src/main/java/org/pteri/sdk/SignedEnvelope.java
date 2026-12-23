package org.pteri.sdk;

/** An envelope with its signature. Send {@link #toJson()}. */
public final class SignedEnvelope {
    private final Envelope envelope;
    private final String address;
    private final String signature;

    SignedEnvelope(Envelope envelope, String address, String signature) {
        this.envelope = envelope;
        this.address = address;
        this.signature = signature;
    }

    public Envelope envelope() {
        return envelope;
    }

    /** Address of the signer. */
    public String address() {
        return address;
    }

    public String signature() {
        return signature;
    }

    /** JSON text, ready to send. */
    public String toJson() {
        return "{\"envelope\":" + envelope.toCanonicalJson()
                + ",\"address\":" + Json.quote(address)
                + ",\"signature\":" + Json.quote(signature) + "}";
    }
}
