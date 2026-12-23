<?php

declare(strict_types=1);

namespace Pteri;

/** Remembers envelope IDs until they expire, so each envelope is accepted only once. */
interface NonceStore
{
    /**
     * Must be atomic: return true if $key was new (and is now stored), false if it was already there.
     * Throwing rejects the envelope with NONCE_STORE_ERROR. Times are Unix milliseconds.
     */
    public function checkAndSet(string $key, int $expiresAt, int $now): bool;
}
