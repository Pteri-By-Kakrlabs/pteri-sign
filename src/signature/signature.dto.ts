import { ApiProperty } from '@nestjs/swagger';

// Working example: the public BIP39 test phrase "abandon ×11 about" (never use it for real),
// no passphrase, path m/44'/7337'/0'/0'/0', signing "hello pteri".
const EXAMPLE_ADDRESS = 'ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9';
const EXAMPLE_SIGNATURE =
  'aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y-rxhFeOxCox5J1prnoqVNQtB6yuZuxBnRpbLPmGyRUmePgtmV_MZtWxKLB6ocXjvyeQnPbf3g5oNofeVP1G8wG';

export class VerifyRequestDto {
  @ApiProperty({
    description: 'Pteri address of the claimed signer ("pt" + 40 hex chars).',
    example: EXAMPLE_ADDRESS,
  })
  address!: string;

  @ApiProperty({
    description:
      'The exact message that was signed (UTF-8). Any change, including whitespace, makes the signature invalid.',
    example: 'hello pteri',
  })
  message!: string;

  @ApiProperty({
    description:
      'Base64url signature (96 bytes: 32-byte Ed25519 public key followed by 64-byte signature). Produced by `pteri sign` or `signMessage()` in @pteri/sdk.',
    example: EXAMPLE_SIGNATURE,
  })
  signature!: string;
}

export class VerifyResponseDto {
  @ApiProperty({
    description:
      'True only if the signature is valid for this message and address.',
    example: true,
  })
  valid!: boolean;

  @ApiProperty({
    description:
      'Address of the key embedded in the signature, or null if the signature is malformed. Informational only: trust `valid`, not this field.',
    example: EXAMPLE_ADDRESS,
    nullable: true,
    type: String,
  })
  signer!: string | null;
}

export class EnvelopeDto {
  @ApiProperty({ example: 1, enum: [1] })
  v!: 1;

  @ApiProperty({
    description: 'The attested data. Structured data is sent as a JSON string.',
    example: '{"action":"transfer","amount":5}',
  })
  payload!: string;

  @ApiProperty({
    description: 'Random, unique per envelope (base64url, 16–128 chars).',
    example: 'q3Jv0dX6M1x8gYJk2bQe4w',
  })
  nonce!: string;

  @ApiProperty({
    description: 'Issued-at, Unix epoch ms.',
    example: 1765000000000,
  })
  timestamp!: number;

  @ApiProperty({
    description: 'Expiry, Unix epoch ms. At most 300 000 ms after timestamp.',
    example: 1765000060000,
  })
  expiresAt!: number;

  @ApiProperty({
    description: 'Optional intended verifier.',
    required: false,
    example: 'api.example.com',
  })
  audience?: string;
}

export class VerifyEnvelopeRequestDto {
  @ApiProperty({ type: EnvelopeDto })
  envelope!: EnvelopeDto;

  @ApiProperty({
    description: 'Address of the signer.',
    example: EXAMPLE_ADDRESS,
  })
  address!: string;

  @ApiProperty({
    description:
      'Signature over the canonical envelope (envelope domain prefix).',
  })
  signature!: string;

  @ApiProperty({
    description: 'Optional: reject unless signed by this address.',
    required: false,
    example: EXAMPLE_ADDRESS,
  })
  expectedAddress?: string;
}

export class VerifyEnvelopeResponseDto {
  @ApiProperty({ example: true })
  valid!: boolean;

  @ApiProperty({ nullable: true, type: String, example: EXAMPLE_ADDRESS })
  signer!: string | null;

  @ApiProperty({
    required: false,
    description: 'Present when valid.',
    example: '{"action":"transfer","amount":5}',
  })
  payload?: string;

  @ApiProperty({ required: false, description: 'Present when valid.' })
  expiresAt?: number;

  @ApiProperty({
    required: false,
    description: 'Present when invalid.',
    enum: [
      'MALFORMED',
      'UNSUPPORTED_VERSION',
      'TTL_TOO_LONG',
      'NOT_YET_VALID',
      'EXPIRED',
      'AUDIENCE_MISMATCH',
      'ADDRESS_MISMATCH',
      'BAD_SIGNATURE',
      'REPLAYED',
      'NONCE_STORE_ERROR',
    ],
  })
  reason?: string;
}
