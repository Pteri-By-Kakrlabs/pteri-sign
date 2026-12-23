package org.pteri.sdk;

import java.nio.ByteBuffer;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;

/** BIP39 seed phrases and SLIP-0010 key derivation. */
final class Bip39 {
    // The characters JavaScript treats as whitespace, so every SDK normalises alike.
    private static final Pattern SPACES =
            Pattern.compile("[\\t-\\r \\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff]+");
    private static final Map<String, Integer> INDEX = new HashMap<>();

    static {
        // Fail fast if the bundled list was ever edited.
        String joined = String.join("\n", Wordlist.ENGLISH) + "\n";
        if (Wordlist.ENGLISH.length != 2048 || !Bytes.hex(Bytes.sha256(Bytes.utf8(joined))).equals(Wordlist.SHA256)) {
            throw new IllegalStateException("BIP39 wordlist integrity check failed");
        }
        for (int i = 0; i < 2048; i++) INDEX.put(Wordlist.ENGLISH[i], i);
    }

    private Bip39() {}

    static String normalize(String mnemonic) {
        String text = Normalizer.normalize(mnemonic, Normalizer.Form.NFKD).toLowerCase(Locale.ROOT);
        text = SPACES.matcher(text).replaceAll(" ");
        int start = text.startsWith(" ") ? 1 : 0;
        int end = text.length() > start && text.endsWith(" ") ? text.length() - 1 : text.length();
        return text.substring(start, end);
    }

    static String fromEntropy(byte[] entropy) {
        if (entropy.length < 16 || entropy.length > 32 || entropy.length % 4 != 0) {
            throw new IllegalArgumentException("entropy must be 16, 20, 24, 28 or 32 bytes");
        }
        byte[] bits = Bytes.concat(entropy, Bytes.sha256(entropy));
        String[] words = new String[entropy.length * 3 / 4];
        for (int w = 0; w < words.length; w++) {
            int index = 0;
            for (int b = w * 11; b < w * 11 + 11; b++) index = index << 1 | bits[b / 8] >> 7 - b % 8 & 1;
            words[w] = Wordlist.ENGLISH[index];
        }
        return String.join(" ", words);
    }

    /** Null if a word is unknown or the checksum is wrong. */
    static byte[] toEntropy(String mnemonic) {
        String[] words = normalize(mnemonic).split(" ", -1);
        if (words.length < 12 || words.length > 24 || words.length % 3 != 0) return null;
        byte[] entropy = new byte[words.length / 3 * 4];
        int bit = 0;
        int checksum = 0;
        for (String word : words) {
            Integer index = INDEX.get(word);
            if (index == null) return null;
            for (int i = 10; i >= 0; i--, bit++) {
                int value = index >> i & 1;
                if (bit < entropy.length * 8) entropy[bit / 8] |= (byte) (value << 7 - bit % 8);
                else checksum = checksum << 1 | value;
            }
        }
        int expected = (Bytes.sha256(entropy)[0] & 0xff) >> 8 - words.length / 3;
        return checksum == expected ? entropy : null;
    }

    static byte[] toSeed(String mnemonic, String passphrase) {
        PKCS5S2ParametersGenerator pbkdf2 = new PKCS5S2ParametersGenerator(new SHA512Digest());
        String salt = "mnemonic" + Normalizer.normalize(passphrase, Normalizer.Form.NFKD);
        pbkdf2.init(Bytes.utf8(normalize(mnemonic)), Bytes.utf8(salt), 2048);
        return ((KeyParameter) pbkdf2.generateDerivedParameters(512)).getKey();
    }

    /** SLIP-0010 for Ed25519. Every index is hardened automatically. */
    static byte[] deriveEd25519(byte[] seed, int... path) {
        byte[] node = Bytes.hmacSha512(Bytes.utf8("ed25519 seed"), seed);
        for (int index : path) {
            if (index < 0) throw new IllegalArgumentException("invalid path index: " + index);
            byte[] number = ByteBuffer.allocate(4).putInt(index | 0x80000000).array();
            byte[] data = Bytes.concat(new byte[1], Arrays.copyOf(node, 32), number);
            node = Bytes.hmacSha512(Arrays.copyOfRange(node, 32, 64), data);
        }
        return Arrays.copyOf(node, 32);
    }
}
