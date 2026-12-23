package org.pteri.sdk;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Encoding and hashing helpers that match the other Pteri SDKs exactly. */
final class Bytes {
    private static final Pattern KEY = Pattern.compile("[0-9a-fA-F]{64}");
    // 96 bytes are exactly 128 characters. Stray "=" padding is tolerated, as in the other SDKs.
    private static final Pattern SIGNATURE = Pattern.compile("([A-Za-z0-9_-]{128})={0,2}");
    private static final SecureRandom RANDOM = new SecureRandom();

    private Bytes() {}

    static byte[] random(int length) {
        byte[] out = new byte[length];
        RANDOM.nextBytes(out);
        return out;
    }

    /** UTF-8. Unpaired surrogates become U+FFFD, as in JavaScript (getBytes would write "?"). */
    static byte[] utf8(String text) {
        StringBuilder fixed = null;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isSurrogate(c)) continue;
            if (i + 1 < text.length() && Character.isSurrogatePair(c, text.charAt(i + 1))) {
                i++;
            } else {
                if (fixed == null) fixed = new StringBuilder(text);
                fixed.setCharAt(i, '\ufffd');
            }
        }
        return (fixed == null ? text : fixed.toString()).getBytes(StandardCharsets.UTF_8);
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) out.write(p, 0, p.length);
        return out.toByteArray();
    }

    static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) md.update(p);
            return md.digest();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] hmacSha512(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA512");
            mac.init(new SecretKeySpec(key, "HmacSHA512"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(Character.forDigit(b >> 4 & 15, 16)).append(Character.forDigit(b & 15, 16));
        return sb.toString();
    }

    /** 64 hex characters to 32 bytes. Never puts the value in the error: it may be a private key. */
    static byte[] key(String hex, String name) {
        if (hex == null || !KEY.matcher(hex).matches()) {
            throw new IllegalArgumentException(name + " must be 32 bytes of hex");
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        return out;
    }

    static String base64url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** The 96 bytes of a signature, or null if malformed. */
    static byte[] signature(String text) {
        if (text == null) return null;
        Matcher m = SIGNATURE.matcher(text);
        return m.matches() ? Base64.getUrlDecoder().decode(m.group(1)) : null;
    }
}
