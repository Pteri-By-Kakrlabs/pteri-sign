<?php

declare(strict_types=1);

namespace Pteri;

/**
 * BIP39 seed phrases and SLIP-0010 key derivation.
 *
 * @internal Use the Pteri class.
 */
final class Bip39
{
    // The characters JavaScript treats as whitespace, so every SDK normalises alike.
    private const SPACES = '/[\x09-\x0d\x20\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]+/u';

    /** @var list<string>|null */
    private static ?array $words = null;

    /** @return list<string> */
    private static function words(): array
    {
        if (self::$words === null) {
            $words = preg_split('/\s+/', trim(Wordlist::ENGLISH)) ?: [];
            // Fail fast if the bundled list was ever edited.
            if (count($words) !== 2048 || hash('sha256', implode("\n", $words) . "\n") !== Wordlist::SHA256) {
                throw new \LogicException('BIP39 wordlist integrity check failed');
            }
            self::$words = $words;
        }

        return self::$words;
    }

    private static function nfkd(#[\SensitiveParameter] string $text): string
    {
        if (preg_match('/[^\x00-\x7f]/', $text) !== 1) {
            return $text;
        }
        $normalized = \Normalizer::normalize($text, \Normalizer::FORM_KD);
        if (!is_string($normalized)) {
            throw new \InvalidArgumentException('seed phrase and passphrase must be valid UTF-8');
        }

        return $normalized;
    }

    public static function normalize(#[\SensitiveParameter] string $mnemonic): string
    {
        return trim((string) preg_replace(self::SPACES, ' ', strtolower(self::nfkd($mnemonic))), ' ');
    }

    public static function fromEntropy(#[\SensitiveParameter] string $entropy): string
    {
        $bytes = strlen($entropy);
        if ($bytes < 16 || $bytes > 32 || $bytes % 4 !== 0) {
            throw new \InvalidArgumentException('entropy must be 16, 20, 24, 28 or 32 bytes');
        }
        $bits = self::bits($entropy) . substr(self::bits(hash('sha256', $entropy, true)), 0, intdiv($bytes, 4));
        $words = self::words();

        return implode(' ', array_map(static fn (string $b): string => $words[(int) bindec($b)], str_split($bits, 11)));
    }

    /** Entropy bytes, or null if a word is unknown or the checksum is wrong. */
    public static function toEntropy(#[\SensitiveParameter] string $mnemonic): ?string
    {
        $words = explode(' ', self::normalize($mnemonic));
        if (!in_array(count($words), [12, 15, 18, 21, 24], true)) {
            return null;
        }
        $index = array_flip(self::words());
        $bits = '';
        foreach ($words as $word) {
            if (!isset($index[$word])) {
                return null;
            }
            $bits .= sprintf('%011b', $index[$word]);
        }
        $checksumBits = intdiv(count($words), 3);
        $entropy = '';
        foreach (str_split(substr($bits, 0, -$checksumBits), 8) as $byte) {
            $entropy .= chr((int) bindec($byte));
        }
        $expected = substr(self::bits(hash('sha256', $entropy, true)), 0, $checksumBits);

        return $expected === substr($bits, -$checksumBits) ? $entropy : null;
    }

    public static function toSeed(#[\SensitiveParameter] string $mnemonic, #[\SensitiveParameter] string $passphrase = ''): string
    {
        return hash_pbkdf2('sha512', self::normalize($mnemonic), 'mnemonic' . self::nfkd($passphrase), 2048, 64, true);
    }

    /**
     * SLIP-0010 for Ed25519. Every index is hardened automatically.
     *
     * @param list<int> $path
     */
    public static function deriveEd25519(#[\SensitiveParameter] string $seed, array $path): string
    {
        $node = hash_hmac('sha512', $seed, 'ed25519 seed', true);
        foreach ($path as $index) {
            if ($index < 0 || $index > 0x7fffffff) {
                throw new \InvalidArgumentException("invalid path index: $index");
            }
            $data = "\0" . substr($node, 0, 32) . pack('N', $index | 0x80000000);
            $node = hash_hmac('sha512', $data, substr($node, 32), true);
        }

        return substr($node, 0, 32);
    }

    private static function bits(string $bytes): string
    {
        $bits = '';
        foreach (str_split($bytes) as $byte) {
            $bits .= sprintf('%08b', ord($byte));
        }

        return $bits;
    }
}
