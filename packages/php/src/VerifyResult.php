<?php

declare(strict_types=1);

namespace Pteri;

/** Result of Pteri::verifyEnvelope(). Check ->valid: a PHP object is always truthy. */
final class VerifyResult
{
    /** @internal */
    public function __construct(
        public readonly bool $valid,
        /** The verified envelope, or null when not valid. */
        public readonly ?Envelope $envelope,
        /** Who signed. When not valid this is only a claim, or null. */
        public readonly ?string $signer,
        /** Why it was rejected, e.g. "EXPIRED". Null when valid. */
        public readonly ?string $reason,
    ) {
    }
}
