package org.pteri.sdk;

/** A key pair as hex text. The private key is left out of {@link #toString()}. */
public final class Wallet {
    private final String privateKey;
    private final String publicKey;
    private final String address;
    private final String path;

    Wallet(byte[] privateKey, PteriSigner signer) {
        this.privateKey = Bytes.hex(privateKey);
        this.publicKey = signer.publicKey();
        this.address = signer.address();
        this.path = signer.path();
    }

    /** 64 hex characters. Keep secret. */
    public String privateKey() {
        return privateKey;
    }

    /** 64 hex characters. */
    public String publicKey() {
        return publicKey;
    }

    /** "pt" + 40 hex characters. */
    public String address() {
        return address;
    }

    /** Derivation path, or null if the wallet has no seed phrase. */
    public String path() {
        return path;
    }

    @Override
    public String toString() {
        return "Wallet(" + address + ")";
    }
}
