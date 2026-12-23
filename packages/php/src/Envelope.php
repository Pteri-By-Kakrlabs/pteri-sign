<?php

declare(strict_types=1);

namespace Pteri;

/** The part of an envelope that is signed. */
final class Envelope implements \JsonSerializable
{
    public const VERSION = 1;

    public function __construct(
        /** The attested text. Use json_encode() for structured data. */
        public readonly string $payload,
        /** Unique per envelope, 16-128 base64url characters. */
        public readonly string $nonce,
        /** Issued at, Unix milliseconds. */
        public readonly int $timestamp,
        /** Expiry, Unix milliseconds. */
        public readonly int $expiresAt,
        /** The service this is meant for, e.g. "api.example.com". */
        public readonly ?string $audience = null,
    ) {
        $max = 2 ** 53 - 1;
        $problem = match (true) {
            preg_match('//u', $payload) !== 1 => 'payload must be valid UTF-8',
            preg_match('/^[A-Za-z0-9_-]{16,128}$/D', $nonce) !== 1 => 'nonce must be 16-128 base64url characters',
            $timestamp < 0 || $timestamp > $max => 'timestamp must be a non-negative integer (ms)',
            $expiresAt <= $timestamp || $expiresAt > $max => 'expiresAt must be after timestamp',
            $audience !== null && !self::isAudience($audience) => 'audience must be 1-256 characters of valid UTF-8',
            default => null,
        };
        if ($problem !== null) {
            throw new \InvalidArgumentException("invalid envelope: $problem");
        }
    }

    private static function isAudience(string $text): bool
    {
        // Length as JavaScript counts it: characters outside the basic plane (4 bytes in UTF-8) count twice.
        $length = preg_match_all('/[^\x80-\xbf]/', $text) + preg_match_all('/[\xf0-\xff]/', $text);

        return preg_match('//u', $text) === 1 && $length >= 1 && $length <= 256;
    }

    /** The exact string that is signed: fixed key order, no whitespace, JSON.stringify escaping. */
    public function canonicalize(): string
    {
        return json_encode(
            $this,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_LINE_TERMINATORS,
        );
    }

    /** @return array<string, int|string> Wire format in canonical order. */
    public function jsonSerialize(): array
    {
        return ['v' => self::VERSION]
            + ($this->audience === null ? [] : ['audience' => $this->audience])
            + ['nonce' => $this->nonce, 'timestamp' => $this->timestamp, 'expiresAt' => $this->expiresAt, 'payload' => $this->payload];
    }
}
