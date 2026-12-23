<?php

declare(strict_types=1);

namespace Pteri;

/**
 * Wallets, signing, verification and replay-protected envelopes.
 *
 *   address   = "pt" + first 40 hex characters of SHA-256(publicKey)
 *   signature = base64url(publicKey[32] + Ed25519(SHA-256(prefix + message))[64])
 */
final class Pteri
{
    /** Frozen permanently: changing it would change every derived address. */
    public const COIN_TYPE = 7337;
    public const MESSAGE_PREFIX = "Pteri Signed Message:\n";
    /** A different prefix, so a plain message signature can never pass as an envelope. */
    public const ENVELOPE_PREFIX = "Pteri Signed Envelope:\n";
    /** Seconds. */
    public const MAX_TTL = 300;
    private const FIELDS = ['v', 'payload', 'nonce', 'timestamp', 'expiresAt', 'audience'];

    private function __construct()
    {
    }

    // ── wallets ───────────────────────────────────────────

    /** New random seed phrase of 24 or 12 words. */
    public static function generateMnemonic(int $words = 24): string
    {
        return Bip39::fromEntropy(random_bytes(match ($words) {
            12 => 16,
            24 => 32,
            default => throw new \InvalidArgumentException('words must be 12 or 24'),
        }));
    }

    public static function isValidMnemonic(#[\SensitiveParameter] string $mnemonic): bool
    {
        try {
            return Bip39::toEntropy($mnemonic) !== null;
        } catch (\InvalidArgumentException) { // not UTF-8
            return false;
        }
    }

    /**
     * Wallet for a seed phrase, including its private key as text. Prefer PteriSigner::fromMnemonic().
     *
     * @throws \InvalidArgumentException if the phrase is invalid
     */
    public static function walletFromMnemonic(
        #[\SensitiveParameter]
        string $mnemonic,
        #[\SensitiveParameter]
        string $passphrase = '',
        int $account = 0,
        int $index = 0,
    ): Wallet {
        $signer = PteriSigner::fromMnemonic($mnemonic, $passphrase, $account, $index);
        $key = Bip39::deriveEd25519(Bip39::toSeed($mnemonic, $passphrase), [44, self::COIN_TYPE, $account, 0, $index]);

        return new Wallet(bin2hex($key), $signer->publicKey, $signer->address, $signer->path);
    }

    /** @param string $privateKey 64 hex characters */
    public static function walletFromPrivateKey(#[\SensitiveParameter] string $privateKey): Wallet
    {
        $signer = PteriSigner::fromPrivateKey($privateKey);

        return new Wallet(strtolower($privateKey), $signer->publicKey, $signer->address);
    }

    /** New random wallet with no seed phrase. */
    public static function generateWallet(): Wallet
    {
        return self::walletFromPrivateKey(bin2hex(random_bytes(32)));
    }

    /** @param string $publicKey 64 hex characters */
    public static function addressFromPublicKey(string $publicKey): string
    {
        return 'pt' . substr(hash('sha256', self::hexKey($publicKey, 'publicKey')), 0, 40);
    }

    /** True for "pt" + 40 lower-case hex characters. Checks the format only. */
    public static function isAddress(mixed $value): bool
    {
        return is_string($value) && preg_match('/^pt[0-9a-f]{40}$/D', $value) === 1;
    }

    // ── messages ──────────────────────────────────────────

    /** Sign with a private key (64 hex characters). Prefer PteriSigner. */
    public static function signMessage(#[\SensitiveParameter] string $privateKey, string $message): string
    {
        return PteriSigner::fromPrivateKey($privateKey)->signMessage($message);
    }

    /** True only if $address signed exactly $message. Bad input is false, never an exception. */
    public static function verifyMessage(string $address, string $message, string $signature): bool
    {
        return self::verify(self::MESSAGE_PREFIX, $address, $message, $signature);
    }

    /** Address embedded in a signature, NOT verified. Null if malformed. */
    public static function signerAddress(string $signature): ?string
    {
        $raw = self::decodeSignature($signature);

        return $raw === null ? null : self::addressFromPublicKey(bin2hex(substr($raw, 0, 32)));
    }

    // ── envelopes ─────────────────────────────────────────

    /**
     * Sign text inside an envelope that expires.
     *
     * @param int|float $ttl   lifetime in seconds, up to 300
     * @param ?string   $nonce tests only
     * @param ?int      $nowMs tests only
     */
    public static function signEnvelope(
        PteriSigner $signer,
        string $payload,
        int|float $ttl = 60,
        ?string $audience = null,
        ?string $nonce = null,
        ?int $nowMs = null,
    ): SignedEnvelope {
        $ttlMs = round($ttl * 1000);
        if (!($ttlMs >= 1 && $ttlMs <= self::MAX_TTL * 1000)) {
            throw new \InvalidArgumentException('ttl must be more than 0 and at most 300 seconds');
        }
        $now = $nowMs ?? self::nowMs();
        $envelope = new Envelope($payload, $nonce ?? self::base64url(random_bytes(16)), $now, $now + (int) $ttlMs, $audience);

        return new SignedEnvelope($envelope, $signer->address, $signer->signCanonicalEnvelope($envelope->canonicalize()));
    }

    /**
     * Verify an envelope. A bad envelope never throws: check ->valid and ->reason.
     *
     * @param mixed       $signed     JSON text (e.g. the request body), decoded JSON, or a SignedEnvelope
     * @param ?string     $audience   require this exact audience
     * @param ?string     $address    require this signer
     * @param ?NonceStore $nonceStore accept each envelope only once
     * @param int|float   $clockSkew  allowed clock difference in seconds
     * @param int|float   $maxTtl     reject lifetimes longer than this, in seconds
     * @param ?int        $nowMs      tests only
     */
    public static function verifyEnvelope(
        mixed $signed,
        ?string $audience = null,
        ?string $address = null,
        ?NonceStore $nonceStore = null,
        int|float $clockSkew = 30,
        int|float $maxTtl = self::MAX_TTL,
        ?int $nowMs = null,
    ): VerifyResult {
        // The order of these checks is part of the spec: the first failure wins.
        $raw = self::fields($signed);
        $fields = self::fields($raw['envelope'] ?? null, false);
        $claimed = $raw['address'] ?? null;
        $signature = $raw['signature'] ?? null;
        if ($fields === null || !is_string($claimed) || !is_string($signature)) {
            return self::fail('MALFORMED');
        }
        $signer = self::signerAddress($signature);
        if ($signer === null || !self::isAddress(strtolower($claimed))) {
            return self::fail('MALFORMED', $signer);
        }
        if (self::safeInt($fields['v'] ?? null) !== Envelope::VERSION) {
            return self::fail('UNSUPPORTED_VERSION', $signer);
        }
        $e = self::parseEnvelope($fields);
        if ($e === null) {
            return self::fail('MALFORMED', $signer);
        }

        $now = $nowMs ?? self::nowMs();
        $skew = (int) round($clockSkew * 1000);
        if ($e->expiresAt - $e->timestamp > min($maxTtl, self::MAX_TTL) * 1000) {
            return self::fail('TTL_TOO_LONG', $signer);
        }
        if ($e->timestamp > $now + $skew) {
            return self::fail('NOT_YET_VALID', $signer);
        }
        if ($now - $skew >= $e->expiresAt) {
            return self::fail('EXPIRED', $signer);
        }
        if ($audience !== null && $e->audience !== $audience) {
            return self::fail('AUDIENCE_MISMATCH', $signer);
        }
        if ($address !== null && strtolower($address) !== strtolower($claimed)) {
            return self::fail('ADDRESS_MISMATCH', $signer);
        }
        if (!self::verify(self::ENVELOPE_PREFIX, $claimed, $e->canonicalize(), $signature)) {
            return self::fail('BAD_SIGNATURE', $signer);
        }

        // Only genuine envelopes are recorded, so forgeries cannot fill the store.
        if ($nonceStore !== null) {
            try {
                $fresh = $nonceStore->checkAndSet("$signer:$e->nonce", $e->expiresAt + $skew, $now);
            } catch (\Throwable) {
                return self::fail('NONCE_STORE_ERROR', $signer);
            }
            if (!$fresh) {
                return self::fail('REPLAYED', $signer);
            }
        }

        return new VerifyResult(true, $e, $signer, null);
    }

    // ── helpers ───────────────────────────────────────────

    /** @internal Hex to 32 bytes. Never puts the value in the error: it may be a private key. */
    public static function hexKey(#[\SensitiveParameter] string $hex, string $name): string
    {
        if (preg_match('/^[0-9a-fA-F]{64}$/D', $hex) !== 1) {
            throw new \InvalidArgumentException("$name must be 32 bytes of hex");
        }

        return (string) hex2bin($hex);
    }

    /** @internal */
    public static function base64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private static function decodeSignature(string $signature): ?string
    {
        // 96 bytes are exactly 128 characters. Stray "=" padding is tolerated, as in the other SDKs.
        if (preg_match('/^([A-Za-z0-9_-]{128})={0,2}$/D', $signature, $match) !== 1) {
            return null;
        }

        return base64_decode(strtr($match[1], '-_', '+/'), true) ?: null;
    }

    private static function verify(string $prefix, string $address, string $message, string $signature): bool
    {
        $raw = self::decodeSignature($signature);
        if ($raw === null || self::signerAddress($signature) !== strtolower($address)) {
            return false;
        }
        try {
            return sodium_crypto_sign_verify_detached(
                substr($raw, 32),
                hash('sha256', $prefix . $message, true),
                substr($raw, 0, 32),
            );
        } catch (\SodiumException) {
            return false;
        }
    }

    private static function nowMs(): int
    {
        return (int) floor(microtime(true) * 1000);
    }

    private static function fail(string $reason, ?string $signer = null): VerifyResult
    {
        return new VerifyResult(false, null, $signer, $reason);
    }

    /**
     * JSON text, a decoded JSON object or a SignedEnvelope as an array of fields. Null for anything else.
     *
     * @return array<array-key, mixed>|null
     */
    private static function fields(mixed $value, bool $allowText = true): ?array
    {
        if ($allowText && $value instanceof SignedEnvelope) {
            $value = ['envelope' => $value->envelope->jsonSerialize(), 'address' => $value->address, 'signature' => $value->signature];
        }
        if ($allowText && is_string($value)) {
            $value = json_decode($value);
        }

        return match (true) {
            $value instanceof \stdClass => (array) $value,
            is_array($value) && !array_is_list($value) => $value,
            default => null,
        };
    }

    /** An integer JavaScript represents exactly. JSON 1000, 1e3 and 1000.0 are the same number. */
    private static function safeInt(mixed $value): ?int
    {
        $max = 2 ** 53 - 1;
        if (is_float($value) && floor($value) === $value && abs($value) <= $max) {
            return (int) $value;
        }

        return is_int($value) && abs($value) <= $max ? $value : null;
    }

    /** @param array<array-key, mixed> $f */
    private static function parseEnvelope(array $f): ?Envelope
    {
        foreach (array_keys($f) as $key) {
            if (!in_array($key, self::FIELDS, true)) {
                return null;
            }
        }
        $timestamp = self::safeInt($f['timestamp'] ?? null);
        $expiresAt = self::safeInt($f['expiresAt'] ?? null);
        $payload = $f['payload'] ?? null;
        $nonce = $f['nonce'] ?? null;
        $audience = $f['audience'] ?? null;
        if ($timestamp === null || $expiresAt === null || !is_string($payload) || !is_string($nonce)) {
            return null;
        }
        if (array_key_exists('audience', $f) && !is_string($audience)) {
            return null;
        }
        try {
            return new Envelope($payload, $nonce, $timestamp, $expiresAt, $audience);
        } catch (\InvalidArgumentException) {
            return null;
        }
    }
}
