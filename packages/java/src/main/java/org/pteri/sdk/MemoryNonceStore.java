package org.pteri.sdk;

import java.util.HashMap;
import java.util.Map;

/**
 * Thread-safe nonce store for ONE process. When full it rejects new envelopes rather than
 * forgetting old ones. With several servers, use a shared store such as Redis.
 */
public final class MemoryNonceStore implements NonceStore {
    private final int maxEntries;
    private final Map<String, Long> seen = new HashMap<>();
    private long lastSweep;

    public MemoryNonceStore() {
        this(100_000);
    }

    public MemoryNonceStore(int maxEntries) {
        this.maxEntries = maxEntries;
    }

    public synchronized int size() {
        return seen.size();
    }

    @Override
    public synchronized boolean checkAndSet(String key, long expiresAt, long now) {
        if (now - lastSweep >= 1000 || seen.size() >= maxEntries) {
            lastSweep = now;
            seen.values().removeIf(expiry -> expiry <= now);
        }
        Long existing = seen.get(key);
        if (existing != null && existing > now) return false;
        if (seen.size() >= maxEntries) throw new IllegalStateException("nonce store is full");
        seen.put(key, expiresAt);
        return true;
    }
}
