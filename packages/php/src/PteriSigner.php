<?php

declare(strict_types=1);

namespace Pteri;

/**
 * A signing identity. Create it with fromMnemonic(), fromPrivateKey() or generate().
 *
 * The private key has no getter and is hidden from var_dump(), serialize() and json_encode().
 */
final class PteriSigner
{
    /** "pt" + 40 hex characters. */
    public readonly string $address;
    /** 64 hex characters. */
    public readonly string $publicKey;
    private readonly string $secretKey;

    private function __construct(
        #[\SensitiveParameter]
        string $seed,
        /** Derivation path, or null if not created from a seed phrase. */
        public readonly ?string $path = null,
    ) {
        $pair = sodium_crypto_sign_seed_keypair($seed);
        $this->secretKey = sodium_crypto_sign_secretkey($pair);
        $this->publicKey = bin2hex(sodium_crypto_sign_publickey($pair));
        $this->address = Pteri::addressFromPublicKey($this->publicKey);
    }

    /** @throws \InvalidArgumentException if the phrase is invalid */
    public static function fromMnemonic(
        #[\SensitiveParameter]
        string $mnemonic,
        #[\SensitiveParameter]
        string $passphrase = '',
        int $account = 0,
        int $index = 0,
    ): self {
        if (Bip39::toEntropy($mnemonic) === null) {
            throw new \InvalidArgumentException('Invalid BIP39 mnemonic (bad word or checksum)');
        }
        $path = [44, Pteri::COIN_TYPE, $account, 0, $index];

        return new self(
            Bip39::deriveEd25519(Bip39::toSeed($mnemonic, $passphrase), $path),
            'm/' . implode('/', array_map(static fn (int $i): string => "$i'", $path)),
        );
    }

    /** @param string $privateKey 64 hex characters */
    public static function fromPrivateKey(#[\SensitiveParameter] string $privateKey): self
    {
        return new self(Pteri::hexKey($privateKey, 'privateKey'));
    }

    /** A temporary random signer. It cannot be backed up. */
    public static function generate(): self
    {
        return new self(random_bytes(32));
    }

    /** Sign text or raw bytes. Returns a 128-character signature. */
    public function signMessage(string $message): string
    {
        return $this->sign(Pteri::MESSAGE_PREFIX, $message);
    }

    /** @internal */
    public function signCanonicalEnvelope(string $canonical): string
    {
        return $this->sign(Pteri::ENVELOPE_PREFIX, $canonical);
    }

    private function sign(string $prefix, string $message): string
    {
        $signature = sodium_crypto_sign_detached(hash('sha256', $prefix . $message, true), $this->secretKey);

        return Pteri::base64url(hex2bin($this->publicKey) . $signature);
    }

    /** @return array<string, ?string> */
    public function __debugInfo(): array
    {
        return ['address' => $this->address, 'publicKey' => $this->publicKey, 'path' => $this->path];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('PteriSigner cannot be serialized');
    }
}
