<?php

declare(strict_types=1);

namespace Pteri;

/** A key pair as hex text. The private key is hidden from var_dump(). */
final class Wallet
{
    public function __construct(
        #[\SensitiveParameter]
        public readonly string $privateKey,
        public readonly string $publicKey,
        public readonly string $address,
        /** Derivation path, or null if the wallet has no seed phrase. */
        public readonly ?string $path = null,
    ) {
    }

    /** @return array<string, ?string> */
    public function __debugInfo(): array
    {
        return ['privateKey' => '[hidden]', 'publicKey' => $this->publicKey, 'address' => $this->address, 'path' => $this->path];
    }
}
