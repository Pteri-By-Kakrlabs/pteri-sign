<?php

declare(strict_types=1);

namespace Pteri;

/**
 * Nonce store for tests and long-running workers with ONE process.
 *
 * Do NOT use it on a normal PHP website: memory is cleared after every request,
 * so repeats would be accepted. Use PdoNonceStore, Redis or your framework's cache.
 */
final class MemoryNonceStore implements NonceStore
{
    /** @var array<string, int> */
    private array $seen = [];
    private int $lastSweep = 0;

    public function __construct(private readonly int $maxEntries = 100_000)
    {
    }

    public function checkAndSet(string $key, int $expiresAt, int $now): bool
    {
        if ($now - $this->lastSweep >= 1000 || count($this->seen) >= $this->maxEntries) {
            $this->lastSweep = $now;
            $this->seen = array_filter($this->seen, static fn (int $expiry): bool => $expiry > $now);
        }
        if (($this->seen[$key] ?? $now) > $now) {
            return false;
        }
        if (count($this->seen) >= $this->maxEntries) {
            throw new \RuntimeException('nonce store is full');
        }
        $this->seen[$key] = $expiresAt;

        return true;
    }
}
