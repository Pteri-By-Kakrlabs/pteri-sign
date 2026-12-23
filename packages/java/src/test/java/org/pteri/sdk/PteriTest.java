package org.pteri.sdk;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

class PteriTest {
    private static final long T0 = 1_765_000_000_000L;
    private static final String PHRASE =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    private final PteriSigner alice = PteriSigner.generate();
    private final PteriSigner bob = PteriSigner.generate();

    // ── helpers ──

    /** Vectors shared with every other Pteri SDK. */
    private static Map<?, ?> vectors(String name) throws Exception {
        return (Map<?, ?>) Json.parse(Files.readString(Path.of("..", "sdk", "test", name)));
    }

    private static List<?> list(Object o) {
        return (List<?>) o;
    }

    private static Map<?, ?> map(Object o) {
        return (Map<?, ?>) o;
    }

    private static String str(Object o) {
        return (String) o;
    }

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return out;
    }

    private static SignOptions at() {
        return new SignOptions().nowMs(T0);
    }

    private static VerifyOptions when(long now) {
        return new VerifyOptions().nowMs(now);
    }

    private static String reason(String json, VerifyOptions o) {
        VerifyResult r = Pteri.verifyEnvelope(json, o);
        assertEquals(r.valid(), r.envelope() != null);
        return r.valid() ? "OK" : r.reason();
    }

    private static String reason(String json) {
        return reason(json, when(T0));
    }

    /** The signed envelope as JSON with one piece of text replaced. */
    private static String edited(SignedEnvelope s, String from, String to) {
        String json = s.toJson();
        assertTrue(json.contains(from), from);
        return json.replace(from, to);
    }

    // ── shared and official vectors ──

    @Test
    void sharedWalletVectors() throws Exception {
        Map<?, ?> v = vectors("vectors.json");
        assertEquals(v.get("messagePrefix"), Pteri.MESSAGE_PREFIX);
        assertEquals(((Double) v.get("coinType")).intValue(), Pteri.COIN_TYPE);
        for (Object item : list(v.get("mnemonicWallets"))) {
            Map<?, ?> w = map(item);
            WalletOptions o = new WalletOptions()
                    .passphrase(str(w.get("passphrase")))
                    .account(((Double) w.get("account")).intValue())
                    .index(((Double) w.get("index")).intValue());
            Wallet wallet = Pteri.walletFromMnemonic(str(w.get("mnemonic")), o);
            assertEquals(w.get("privateKey"), wallet.privateKey());
            assertEquals(w.get("publicKey"), wallet.publicKey());
            assertEquals(w.get("address"), wallet.address());
            assertEquals(w.get("path"), wallet.path());
            checkSignatures(PteriSigner.fromMnemonic(str(w.get("mnemonic")), o), w);
        }
        for (Object item : list(v.get("privateKeyWallets"))) {
            Map<?, ?> w = map(item);
            assertEquals(w.get("publicKey"), Pteri.walletFromPrivateKey(str(w.get("privateKey"))).publicKey());
            checkSignatures(PteriSigner.fromPrivateKey(str(w.get("privateKey"))), w);
        }
    }

    private static void checkSignatures(PteriSigner signer, Map<?, ?> wallet) {
        assertEquals(wallet.get("address"), signer.address());
        for (Object item : list(wallet.get("signatures"))) {
            Map<?, ?> s = map(item);
            assertEquals(s.get("signature"), signer.signMessage(str(s.get("message"))));
            assertTrue(Pteri.verifyMessage(signer.address(), str(s.get("message")), str(s.get("signature"))));
        }
    }

    @Test
    void sharedEnvelopeVectors() throws Exception {
        Map<?, ?> v = vectors("envelope-vectors.json");
        assertEquals(v.get("envelopePrefix"), Pteri.ENVELOPE_PREFIX);
        for (Object item : list(v.get("cases"))) {
            Map<?, ?> c = map(item);
            Map<?, ?> signed = map(c.get("signed"));
            Map<?, ?> e = map(signed.get("envelope"));
            long timestamp = ((Double) e.get("timestamp")).longValue();
            long expiresAt = ((Double) e.get("expiresAt")).longValue();
            SignedEnvelope s = Pteri.signEnvelope(
                    PteriSigner.fromPrivateKey(str(c.get("privateKey"))),
                    str(e.get("payload")),
                    new SignOptions()
                            .ttl(Duration.ofMillis(expiresAt - timestamp))
                            .audience(str(e.get("audience")))
                            .nonce(str(e.get("nonce")))
                            .nowMs(timestamp));
            assertEquals(c.get("canonical"), s.envelope().toCanonicalJson());
            assertEquals(signed, Json.parse(s.toJson()));
            VerifyOptions o = when(((Double) c.get("verifyAt")).longValue()).audience(str(e.get("audience")));
            assertEquals("OK", reason(s.toJson(), o));
        }
    }

    @Test
    void officialBip39AndSlip10Vectors() {
        String[][] cases = {
            {"00".repeat(16), PHRASE, "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"},
            {"ff".repeat(32), "zoo ".repeat(23) + "vote", "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad"},
            {"9e885d952ad362caeb4efe34a8e91bd2", "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic", "274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028"},
        };
        for (String[] c : cases) {
            assertEquals(c[1], Bip39.fromEntropy(hex(c[0])));
            assertEquals(c[0], Bytes.hex(Bip39.toEntropy(c[1])));
            assertEquals(c[2], Bytes.hex(Bip39.toSeed(c[1], "TREZOR")));
        }
        byte[] seed = hex("000102030405060708090a0b0c0d0e0f");
        assertEquals("2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7", Bytes.hex(Bip39.deriveEd25519(seed)));
        assertEquals("b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2", Bytes.hex(Bip39.deriveEd25519(seed, 0, 1)));
    }

    // ── wallets and messages ──

    @Test
    void mnemonics() {
        assertEquals(24, Pteri.generateMnemonic().split(" ").length);
        assertEquals(12, Pteri.generateMnemonic(12).split(" ").length);
        for (int i = 0; i < 50; i++) assertTrue(Pteri.isValidMnemonic(Pteri.generateMnemonic(i % 2 == 0 ? 12 : 24)));
        for (String bad : Arrays.asList(null, "", " ", "hello world", PHRASE + "t", PHRASE.replace("about", "abandon"))) {
            assertFalse(Pteri.isValidMnemonic(bad));
        }
        String messy = "\n " + PHRASE.toUpperCase().replace(" ", " \u3000") + " ";
        assertEquals(PteriSigner.fromMnemonic(PHRASE).address(), PteriSigner.fromMnemonic(messy).address());
        assertThrows(IllegalArgumentException.class, () -> PteriSigner.fromMnemonic("hello world"));
        assertThrows(IllegalArgumentException.class, () -> PteriSigner.fromMnemonic(PHRASE, new WalletOptions().index(-1)));
        assertThrows(IllegalArgumentException.class, () -> Pteri.generateMnemonic(15));
    }

    @Test
    void tamperingIsRejected() {
        String signature = alice.signMessage("pay 1");
        assertTrue(Pteri.verifyMessage(alice.address().toUpperCase(), "pay 1", signature));
        assertEquals(alice.address(), Pteri.signerAddress(signature));
        assertFalse(Pteri.verifyMessage(alice.address(), "pay 100", signature));
        assertFalse(Pteri.verifyMessage(bob.address(), "pay 1", signature));
        byte[] raw = Bytes.signature(signature);
        byte[] swapped = Bytes.concat(hex(bob.publicKey()), Arrays.copyOfRange(raw, 32, 96));
        assertFalse(Pteri.verifyMessage(bob.address(), "pay 1", Bytes.base64url(swapped)));
        for (String bad : Arrays.asList(null, "", "junk", "!".repeat(128), signature + "\n", signature + "===")) {
            assertFalse(Pteri.verifyMessage(alice.address(), "pay 1", bad));
        }
        assertFalse(Pteri.verifyMessage(null, "pay 1", signature));
        assertFalse(Pteri.verifyMessage(alice.address(), (String) null, signature));
        assertFalse(Pteri.isAddress(alice.address() + "\n"));
    }

    @Test
    void secretsAreNotPrinted() {
        Wallet w = Pteri.generateWallet();
        assertFalse((w + " " + PteriSigner.fromPrivateKey(w.privateKey())).contains(w.privateKey()));
        Exception e = assertThrows(IllegalArgumentException.class, () -> PteriSigner.fromPrivateKey("secret-value"));
        assertFalse(e.getMessage().contains("secret-value"));
    }

    // ── envelopes ──

    @Test
    void lifetimes() {
        assertTrue(Pteri.verifyEnvelope(Pteri.signEnvelope(alice, "x").toJson(), new VerifyOptions()).valid()); // real clock
        assertEquals(T0 + 60_000, Pteri.signEnvelope(alice, "x", at()).envelope().expiresAt());
        for (long ms : new long[] {-1, 0, 300_001}) {
            assertThrows(IllegalArgumentException.class, () -> Pteri.signEnvelope(alice, "x", at().ttl(Duration.ofMillis(ms))));
        }
    }

    @Test
    void timeWindowAudienceAndAddress() {
        SignedEnvelope s = Pteri.signEnvelope(alice, "x", at().ttl(Duration.ofSeconds(10)).audience("a"));
        String json = s.toJson();
        assertEquals("OK", reason(json, when(T0 + 39_999).audience("a").address(alice.address().toUpperCase())));
        assertEquals("EXPIRED", reason(json, when(T0 + 40_000)));
        assertEquals("EXPIRED", reason(json, when(T0 + 10_000).clockSkew(Duration.ZERO)));
        assertEquals("NOT_YET_VALID", reason(json, when(T0 - 30_001)));
        assertEquals("TTL_TOO_LONG", reason(json, when(T0).maxTtl(Duration.ofSeconds(5))));
        String tooLong = edited(s, "" + (T0 + 10_000), "" + (T0 + 300_001));
        assertEquals("TTL_TOO_LONG", reason(tooLong, when(T0).maxTtl(Duration.ofDays(1))));
        assertEquals("AUDIENCE_MISMATCH", reason(json, when(T0).audience("b")));
        assertEquals("AUDIENCE_MISMATCH", reason(Pteri.signEnvelope(alice, "x", at()).toJson(), when(T0).audience("a")));
        assertEquals("ADDRESS_MISMATCH", reason(json, when(T0).address(bob.address())));
    }

    @Test
    void anyEditBreaksTheSignature() {
        SignedEnvelope s = Pteri.signEnvelope(alice, "pay", at().audience("svc"));
        assertEquals("BAD_SIGNATURE", reason(edited(s, "\"pay\"", "\"PAY\"")));
        assertEquals("BAD_SIGNATURE", reason(edited(s, s.envelope().nonce(), "A".repeat(22))));
        assertEquals("BAD_SIGNATURE", reason(edited(s, "" + T0, "" + (T0 - 1))));
        assertEquals("BAD_SIGNATURE", reason(edited(s, "\"svc\"", "\"other\"")));
        assertEquals("BAD_SIGNATURE", reason(edited(s, "\"audience\":\"svc\",", "")));
        assertEquals("BAD_SIGNATURE", reason(edited(s, alice.address(), bob.address())));
        String asMessage = alice.signMessage(s.envelope().toCanonicalJson());
        assertEquals("BAD_SIGNATURE", reason(edited(s, s.signature(), asMessage)));
    }

    @Test
    void malformedInputNeverThrows() {
        for (String bad : Arrays.asList(null, "", "x", "1", "[]", "{}", "{\"envelope\":{}}", "{\"envelope\":[]}", "[".repeat(100_000), "\"\\u12", "{\"a\":1,}")) {
            assertEquals("MALFORMED", reason(bad));
        }
        SignedEnvelope s = Pteri.signEnvelope(alice, "pay", at().audience("svc"));
        String nonce = "\"" + s.envelope().nonce() + "\"";
        String[][] edits = {
            {nonce, "\"short\""}, {nonce, "\"" + "A".repeat(22) + "\\n\""}, {nonce, "null"}, {"" + T0, "1.5"}, {"" + T0, "true"},
            {"" + T0, "\"" + T0 + "\""}, {"" + T0, "9007199254740992"}, {"" + T0, "1e999"}, {"" + T0, "NaN"}, {"\"pay\"", "7"},
            {"\"v\":1", "\"v\":1,\"extra\":1"}, {"\"svc\"", "\"\""}, {"\"svc\"", "null"}, {"\"svc\"", "\"" + "a".repeat(257) + "\""},
            {s.signature(), "junk"}, {alice.address(), "junk"},
        };
        for (String[] e : edits) assertEquals("MALFORMED", reason(edited(s, e[0], e[1])), e[1]);
        for (String v : new String[] {"2", "\"1\"", "true", "null"}) {
            assertEquals("UNSUPPORTED_VERSION", reason(edited(s, "\"v\":1", "\"v\":" + v)));
        }
        assertEquals("OK", reason(edited(s, "\"v\":1", " \"v\" : 1.0 ")));
    }

    // ── nonce stores ──

    @Test
    void replaysAreRejected() {
        MemoryNonceStore store = new MemoryNonceStore();
        SignedEnvelope s = Pteri.signEnvelope(alice, "pay", at().nonce("SAME_NONCE_1234567890"));
        SignedEnvelope other = Pteri.signEnvelope(bob, "pay", at().nonce("SAME_NONCE_1234567890"));
        assertEquals("BAD_SIGNATURE", reason(edited(s, "\"pay\"", "\"evil\""), when(T0).nonceStore(store)));
        assertEquals(0, store.size());
        assertEquals("OK", reason(s.toJson(), when(T0).nonceStore(store)));
        assertEquals("REPLAYED", reason(s.toJson(), when(T0 + 1).nonceStore(store)));
        assertEquals("OK", reason(other.toJson(), when(T0).nonceStore(store)));
    }

    @Test
    void onlyOneOfManySimultaneousRequestsWins() {
        MemoryNonceStore store = new MemoryNonceStore();
        String json = Pteri.signEnvelope(alice, "x", at()).toJson();
        AtomicInteger accepted = new AtomicInteger();
        IntStream.range(0, 200).parallel().forEach(i -> {
            if (Pteri.verifyEnvelope(json, when(T0).nonceStore(store)).valid()) accepted.incrementAndGet();
        });
        assertEquals(1, accepted.get());
    }

    @Test
    void storeForgetsExpiredEntriesAndFailsClosed() {
        MemoryNonceStore store = new MemoryNonceStore();
        assertTrue(store.checkAndSet("a", T0 + 10, T0));
        assertFalse(store.checkAndSet("a", T0 + 10, T0 + 5));
        assertTrue(store.checkAndSet("b", T0 + 5_000, T0 + 2_000));
        assertEquals(1, store.size());
        MemoryNonceStore full = new MemoryNonceStore(1);
        full.checkAndSet("a", T0 + 1_000, T0);
        NonceStore broken = (key, expiresAt, now) -> {
            throw new java.io.IOException("redis down");
        };
        for (NonceStore bad : List.of(full, broken)) {
            String json = Pteri.signEnvelope(alice, "x", at()).toJson();
            assertEquals("NONCE_STORE_ERROR", reason(json, when(T0).nonceStore(bad)));
        }
    }
}
