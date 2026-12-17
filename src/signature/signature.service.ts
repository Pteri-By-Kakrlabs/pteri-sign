import { Injectable } from '@nestjs/common';
import {
  MemoryNonceStore,
  signerAddress,
  verifyEnvelope,
  verifyMessage,
  type VerifyEnvelopeResult,
} from '@pteri/sdk';

/**
 * Verification service. Holds no keys. Signing happens on the user's side
 * (@pteri/sdk, the `pteri` CLI or the `pteri-mcp` server).
 *
 * Plain messages are verified statelessly. Envelopes are verified statelessly
 * too (signature + 300 s window); the in-memory nonce store additionally rejects
 * duplicates within that window on this instance. It is the only state held,
 * it expires within minutes, and losing it on restart is safe.
 */
@Injectable()
export class SignatureService {
  private readonly nonces = new MemoryNonceStore();
  private readonly audience = process.env.PTERI_AUDIENCE || undefined;

  async verify(address: string, message: string, signature: string) {
    const [valid, signer] = await Promise.all([
      verifyMessage(address, message, signature),
      signerAddress(signature),
    ]);
    return { valid, signer };
  }

  async verifyEnvelope(
    signed: unknown,
    expect: { address?: string } = {},
  ): Promise<
    | { valid: true; signer: string; payload: string; expiresAt: number }
    | { valid: false; reason: string; signer: string | null }
  > {
    const r: VerifyEnvelopeResult = await verifyEnvelope(signed, {
      audience: this.audience,
      address: expect.address,
      nonceStore: this.nonces,
    });
    return r.valid
      ? {
          valid: true,
          signer: r.signer,
          payload: r.envelope.payload,
          expiresAt: r.envelope.expiresAt,
        }
      : { valid: false, reason: r.reason, signer: r.signer };
  }
}
