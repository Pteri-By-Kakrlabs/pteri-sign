import {
  BadRequestException,
  Body,
  Controller,
  HttpCode,
  Post,
} from '@nestjs/common';
import {
  ApiBadRequestResponse,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
} from '@nestjs/swagger';
import {
  VerifyEnvelopeRequestDto,
  VerifyEnvelopeResponseDto,
  VerifyRequestDto,
  VerifyResponseDto,
} from './signature.dto';
import { SignatureService } from './signature.service';

const MAX_BYTES = 1024 * 1024; // 1 MB

/**
 * Verify-only API. There is deliberately no /sign endpoint:
 * a private key or seed phrase should never be sent over the network.
 */
@ApiTags('signature')
@Controller('signature')
export class SignatureController {
  constructor(private readonly signatures: SignatureService) {}

  @Post('verify')
  @HttpCode(200)
  @ApiOperation({
    summary: 'Verify a signed message against an address',
    description:
      'Stateless, Litecoin-style `verifymessage`. The server holds no keys. Sign locally with `@pteri/sdk` or `pteri sign`.',
  })
  @ApiOkResponse({ type: VerifyResponseDto })
  @ApiBadRequestResponse({
    description: 'A field is missing, not a string, or over 1 MB.',
  })
  verify(@Body() body: VerifyRequestDto): Promise<VerifyResponseDto> {
    // Validate synchronously so bad input fails before any crypto runs.
    return this.signatures.verify(
      this.requireString(body?.address, 'address'),
      this.requireString(body?.message, 'message'),
      this.requireString(body?.signature, 'signature'),
    );
  }

  @Post('verify-envelope')
  @HttpCode(200)
  @ApiOperation({
    summary: 'Verify a replay-protected envelope',
    description:
      'Checks the signature, the validity window (max 300 s, ±30 s clock skew), the audience ' +
      '(if PTERI_AUDIENCE is set on the server) and rejects a nonce seen before on this instance. ' +
      'Create envelopes with `signEnvelope()` from `@pteri/sdk` or `pteri envelope`.',
  })
  @ApiOkResponse({ type: VerifyEnvelopeResponseDto })
  @ApiBadRequestResponse({
    description: 'The body is not an object, or a field is too large.',
  })
  verifyEnvelope(
    @Body() body: VerifyEnvelopeRequestDto,
  ): Promise<VerifyEnvelopeResponseDto> {
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      throw new BadRequestException('Body must be a signed envelope object');
    }
    const { expectedAddress, ...signed } = body;
    if (expectedAddress !== undefined) {
      this.requireString(expectedAddress, 'expectedAddress');
    }
    return this.signatures.verifyEnvelope(signed, {
      address: expectedAddress,
    });
  }

  private requireString(value: unknown, field: string): string {
    if (typeof value !== 'string' || value.length === 0) {
      throw new BadRequestException(`"${field}" must be a non-empty string`);
    }
    if (Buffer.byteLength(value, 'utf8') > MAX_BYTES) {
      throw new BadRequestException(`"${field}" is too large`);
    }
    return value;
  }
}
