package org.pteri.sdk;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/**
 * A signing identity. Thread-safe. The private key has no getter and is left out of
 * {@link #toString()}, so pass a signer around instead of key text.
 */
public final class PteriSigner {
    private final Ed25519PrivateKeyParameters key;
    private final byte[] publicKey;
    private final String address;
    private final String path;

    PteriSigner(byte[] privateKey, String path) {
        this.key = new Ed25519PrivateKeyParameters(privateKey, 0);
        this.publicKey = key.generatePublicKey().getEncoded();
        this.address = Pteri.address(publicKey);
        this.path = path;
    }

    /** From a seed phrase. Throws IllegalArgumentException if the phrase is invalid. */
    public static PteriSigner fromMnemonic(String mnemonic) {
        return fromMnemonic(mnemonic, new WalletOptions());
    }

    /** From a seed phrase, with a passphrase, account or index. */
    public static PteriSigner fromMnemonic(String mnemonic, WalletOptions options) {
        return new PteriSigner(derive(mnemonic, options), Pteri.path(options));
    }

    /** From a private key of 64 hex characters. */
    public static PteriSigner fromPrivateKey(String privateKeyHex) {
        return new PteriSigner(Bytes.key(privateKeyHex, "privateKey"), null);
    }

    /** A temporary random signer. It cannot be backed up. */
    public static PteriSigner generate() {
        return new PteriSigner(Bytes.random(32), null);
    }

    static byte[] derive(String mnemonic, WalletOptions o) {
        if (Bip39.toEntropy(mnemonic) == null) {
            throw new IllegalArgumentException("Invalid BIP39 mnemonic (bad word or checksum)");
        }
        byte[] seed = Bip39.toSeed(mnemonic, o.passphrase);
        return Bip39.deriveEd25519(seed, 44, Pteri.COIN_TYPE, o.account, 0, o.index);
    }

    /** "pt" + 40 hex characters. */
    public String address() {
        return address;
    }

    /** 64 hex characters. */
    public String publicKey() {
        return Bytes.hex(publicKey);
    }

    /** Derivation path, or null if not created from a seed phrase. */
    public String path() {
        return path;
    }

    /** Sign text. Returns a 128-character signature. */
    public String signMessage(String message) {
        return signMessage(Bytes.utf8(message));
    }

    /** Sign raw bytes, such as a file. */
    public String signMessage(byte[] message) {
        return sign(Pteri.MESSAGE_PREFIX, message);
    }

    String signCanonicalEnvelope(String canonical) {
        return sign(Pteri.ENVELOPE_PREFIX, Bytes.utf8(canonical));
    }

    private String sign(String prefix, byte[] message) {
        byte[] digest = Bytes.sha256(Bytes.utf8(prefix), message);
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, key);
        signer.update(digest, 0, digest.length);
        return Bytes.base64url(Bytes.concat(publicKey, signer.generateSignature()));
    }

    @Override
    public String toString() {
        return "PteriSigner(" + address + ")";
    }
}
