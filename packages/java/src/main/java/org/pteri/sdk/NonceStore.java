package org.pteri.sdk;

/** Remembers envelope IDs until they expire, so each envelope is accepted only once. */
@FunctionalInterface
public interface NonceStore {
    /**
     * Must be atomic: return true if the key was new (and is now stored), false if it was already there.
     * Throwing rejects the envelope with NONCE_STORE_ERROR. Times are Unix milliseconds.
     */
    boolean checkAndSet(String key, long expiresAt, long now) throws Exception;
}
