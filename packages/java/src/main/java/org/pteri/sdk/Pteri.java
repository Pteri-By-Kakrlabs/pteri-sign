package org.pteri.sdk;

import java.time.Duration;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/**
 * Wallets, signing, verification and replay-protected envelopes.
 *
 * <pre>
 * address   = "pt" + first 40 hex characters of SHA-256(publicKey)
 * signature = base64url(publicKey[32] + Ed25519(SHA-256(prefix + message))[64])
 * </pre>
 */
public final class Pteri {
    /** Frozen permanently: changing it would change every derived address. */
    public static final int COIN_TYPE = 7337;

    public static final String MESSAGE_PREFIX = "Pteri Signed Message:\n";
    /** A different prefix, so a plain message signature can never pass as an envelope. */
    public static final String ENVELOPE_PREFIX = "Pteri Signed Envelope:\n";

    public static final Duration MAX_TTL = Duration.ofSeconds(300);

    private static final Pattern ADDRESS = Pattern.compile("pt[0-9a-f]{40}");
    private static final Set<String> FIELDS = Set.of("v", "payload", "nonce", "timestamp", "expiresAt", "audience");

    private Pteri() {}

    // ── wallets ───────────────────────────────────────────

    /** New random seed phrase of 24 words. */
    public static String generateMnemonic() {
        return generateMnemonic(24);
    }

    /** New random seed phrase of 24 or 12 words. */
    public static String generateMnemonic(int words) {
        if (words != 12 && words != 24) throw new IllegalArgumentException("words must be 12 or 24");
        return Bip39.fromEntropy(Bytes.random(words == 12 ? 16 : 32));
    }

    public static boolean isValidMnemonic(String mnemonic) {
        return mnemonic != null && Bip39.toEntropy(mnemonic) != null;
    }

    /** Wallet for a seed phrase, including its private key as text. Prefer {@link PteriSigner#fromMnemonic}. */
    public static Wallet walletFromMnemonic(String mnemonic, WalletOptions options) {
        byte[] key = PteriSigner.derive(mnemonic, options);
        return new Wallet(key, new PteriSigner(key, path(options)));
    }

    /** Wallet for a private key of 64 hex characters. */
    public static Wallet walletFromPrivateKey(String privateKeyHex) {
        byte[] key = Bytes.key(privateKeyHex, "privateKey");
        return new Wallet(key, new PteriSigner(key, null));
    }

    /** New random wallet with no seed phrase. */
    public static Wallet generateWallet() {
        byte[] key = Bytes.random(32);
        return new Wallet(key, new PteriSigner(key, null));
    }

    /** Address for a public key of 64 hex characters. */
    public static String addressFromPublicKey(String publicKeyHex) {
        return address(Bytes.key(publicKeyHex, "publicKey"));
    }

    /** True for "pt" + 40 lower-case hex characters. Checks the format only. */
    public static boolean isAddress(String value) {
        return value != null && ADDRESS.matcher(value).matches();
    }

    // ── messages ──────────────────────────────────────────

    /** True only if address signed exactly this message. Bad input is false, never an exception. */
    public static boolean verifyMessage(String address, String message, String signature) {
        return message != null && verifyMessage(address, Bytes.utf8(message), signature);
    }

    /** Same, for raw bytes such as a file. */
    public static boolean verifyMessage(String address, byte[] message, String signature) {
        return address != null && message != null && verify(MESSAGE_PREFIX, address, message, signature);
    }

    /** Address embedded in a signature, NOT verified. Null if malformed. */
    public static String signerAddress(String signature) {
        byte[] raw = Bytes.signature(signature);
        return raw == null ? null : address(Arrays.copyOf(raw, 32));
    }

    // ── envelopes ─────────────────────────────────────────

    /** Sign text inside an envelope that expires after 60 seconds. */
    public static SignedEnvelope signEnvelope(PteriSigner signer, String payload) {
        return signEnvelope(signer, payload, new SignOptions());
    }

    /** Sign text inside an envelope that expires. */
    public static SignedEnvelope signEnvelope(PteriSigner signer, String payload, SignOptions o) {
        if (o.ttl.compareTo(Duration.ofMillis(1)) < 0 || o.ttl.compareTo(MAX_TTL) > 0) {
            throw new IllegalArgumentException("ttl must be more than 0 and at most 300 seconds");
        }
        long now = o.nowMs == null ? System.currentTimeMillis() : o.nowMs;
        String nonce = o.nonce == null ? Bytes.base64url(Bytes.random(16)) : o.nonce;
        Envelope e = new Envelope(payload, nonce, now, now + o.ttl.toMillis(), o.audience);
        return new SignedEnvelope(e, signer.address(), signer.signCanonicalEnvelope(e.toCanonicalJson()));
    }

    /**
     * Verify an envelope received as JSON text. A bad envelope never throws:
     * check {@link VerifyResult#valid()} and {@link VerifyResult#reason()}.
     */
    public static VerifyResult verifyEnvelope(String json, VerifyOptions o) {
        // The order of these checks is part of the spec: the first failure wins.
        Map<?, ?> raw = asObject(parse(json));
        Map<?, ?> fields = raw == null ? null : asObject(raw.get("envelope"));
        if (fields == null || !(raw.get("address") instanceof String) || !(raw.get("signature") instanceof String)) {
            return fail("MALFORMED", null);
        }
        String claimed = ((String) raw.get("address")).toLowerCase(Locale.ROOT);
        String signature = (String) raw.get("signature");
        String signer = signerAddress(signature);
        if (signer == null || !isAddress(claimed)) return fail("MALFORMED", signer);
        Long version = safeInteger(fields.get("v"));
        if (version == null || version != 1) return fail("UNSUPPORTED_VERSION", signer);
        Envelope e = envelope(fields);
        if (e == null) return fail("MALFORMED", signer);

        long now = o.nowMs == null ? System.currentTimeMillis() : o.nowMs;
        long skew = o.clockSkew.toMillis();
        long lifetime = e.expiresAt() - e.timestamp();
        if (lifetime > MAX_TTL.toMillis() || lifetime > o.maxTtl.toMillis()) return fail("TTL_TOO_LONG", signer);
        if (e.timestamp() > now + skew) return fail("NOT_YET_VALID", signer);
        if (now - skew >= e.expiresAt()) return fail("EXPIRED", signer);
        if (o.audience != null && !o.audience.equals(e.audience())) return fail("AUDIENCE_MISMATCH", signer);
        if (o.address != null && !o.address.toLowerCase(Locale.ROOT).equals(claimed)) {
            return fail("ADDRESS_MISMATCH", signer);
        }
        if (!verify(ENVELOPE_PREFIX, claimed, Bytes.utf8(e.toCanonicalJson()), signature)) {
            return fail("BAD_SIGNATURE", signer);
        }

        // Only genuine envelopes are recorded, so forgeries cannot fill the store.
        if (o.nonceStore != null) {
            boolean fresh;
            try {
                fresh = o.nonceStore.checkAndSet(signer + ":" + e.nonce(), e.expiresAt() + skew, now);
            } catch (Exception ex) {
                if (ex instanceof InterruptedException) Thread.currentThread().interrupt();
                return fail("NONCE_STORE_ERROR", signer);
            }
            if (!fresh) return fail("REPLAYED", signer);
        }
        return new VerifyResult(e, signer, null);
    }

    // ── helpers ───────────────────────────────────────────

    static String address(byte[] publicKey) {
        return "pt" + Bytes.hex(Bytes.sha256(publicKey)).substring(0, 40);
    }

    static String path(WalletOptions o) {
        return "m/44'/" + COIN_TYPE + "'/" + o.account + "'/0'/" + o.index + "'";
    }

    private static boolean verify(String prefix, String address, byte[] message, String signature) {
        byte[] raw = Bytes.signature(signature);
        if (raw == null) return false;
        byte[] publicKey = Arrays.copyOf(raw, 32);
        if (!address(publicKey).equals(address.toLowerCase(Locale.ROOT))) return false;
        try {
            byte[] digest = Bytes.sha256(Bytes.utf8(prefix), message);
            Ed25519Signer verifier = new Ed25519Signer();
            verifier.init(false, new Ed25519PublicKeyParameters(publicKey, 0));
            verifier.update(digest, 0, digest.length);
            return verifier.verifySignature(Arrays.copyOfRange(raw, 32, 96));
        } catch (RuntimeException e) { // not a valid public key
            return false;
        }
    }

    private static VerifyResult fail(String reason, String signer) {
        return new VerifyResult(null, signer, reason);
    }

    private static Object parse(String json) {
        try {
            return json == null ? null : Json.parse(json);
        } catch (Json.ParseException e) {
            return null;
        }
    }

    private static Map<?, ?> asObject(Object value) {
        return value instanceof Map ? (Map<?, ?>) value : null;
    }

    /** An integer JavaScript represents exactly. JSON 1000, 1e3 and 1000.0 are the same number. */
    private static Long safeInteger(Object value) {
        if (!(value instanceof Double)) return null;
        double d = (Double) value;
        return d == Math.rint(d) && Math.abs(d) <= Envelope.MAX_SAFE_INTEGER ? (long) d : null;
    }

    private static Envelope envelope(Map<?, ?> f) {
        if (!FIELDS.containsAll(f.keySet())) return null;
        Long timestamp = safeInteger(f.get("timestamp"));
        Long expiresAt = safeInteger(f.get("expiresAt"));
        Object payload = f.get("payload");
        Object nonce = f.get("nonce");
        Object audience = f.get("audience");
        if (timestamp == null || expiresAt == null) return null;
        if (!(payload instanceof String) || !(nonce instanceof String)) return null;
        if (f.containsKey("audience") && !(audience instanceof String)) return null;
        try {
            return new Envelope((String) payload, (String) nonce, timestamp, expiresAt, (String) audience);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
