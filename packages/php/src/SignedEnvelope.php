<?php

declare(strict_types=1);

namespace Pteri;

/** An envelope with its signature. json_encode() it, or call toJson(), and send the result. */
final class SignedEnvelope implements \JsonSerializable
{
    public function __construct(
        public readonly Envelope $envelope,
        public readonly string $address,
        public readonly string $signature,
    ) {
    }

    public function toJson(): string
    {
        return json_encode($this, JSON_THROW_ON_ERROR);
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        return ['envelope' => $this->envelope, 'address' => $this->address, 'signature' => $this->signature];
    }
}
