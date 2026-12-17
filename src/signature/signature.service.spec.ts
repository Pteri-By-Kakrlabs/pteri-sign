import { generateWallet, signEnvelope, signMessage } from '@pteri/sdk';
import { SignatureService } from './signature.service';

describe('SignatureService', () => {
  const service = new SignatureService();
  let alice: Awaited<ReturnType<typeof generateWallet>>;
  let sig: string;

  beforeAll(async () => {
    alice = await generateWallet();
    sig = await signMessage(alice.privateKey, 'doc');
  });

  it('needs no config or keys to construct', () => {
    expect(() => new SignatureService()).not.toThrow();
  });

  it('returns valid + signer for a good signature', async () => {
    await expect(service.verify(alice.address, 'doc', sig)).resolves.toEqual({
      valid: true,
      signer: alice.address,
    });
  });

  it('returns valid=false but still reports the embedded signer', async () => {
    await expect(service.verify(alice.address, 'other', sig)).resolves.toEqual({
      valid: false,
      signer: alice.address,
    });
  });

  it('returns signer=null for a malformed signature', async () => {
    await expect(service.verify(alice.address, 'doc', 'junk')).resolves.toEqual(
      { valid: false, signer: null },
    );
  });

  it('is stateless for messages: separate instances agree', async () => {
    expect(
      await new SignatureService().verify(alice.address, 'doc', sig),
    ).toEqual(await service.verify(alice.address, 'doc', sig));
  });

  describe('envelopes', () => {
    it('accepts once, then rejects the replay', async () => {
      const s = new SignatureService();
      const env = await signEnvelope(alice.privateKey, '{"op":1}');
      await expect(s.verifyEnvelope(env)).resolves.toMatchObject({
        valid: true,
        signer: alice.address,
        payload: '{"op":1}',
      });
      await expect(s.verifyEnvelope(env)).resolves.toMatchObject({
        valid: false,
        reason: 'REPLAYED',
      });
    });

    it('checks the expected signer', async () => {
      const bob = await generateWallet();
      const env = await signEnvelope(alice.privateKey, 'x');
      await expect(
        new SignatureService().verifyEnvelope(env, { address: bob.address }),
      ).resolves.toMatchObject({ valid: false, reason: 'ADDRESS_MISMATCH' });
    });

    it('rejects expired envelopes', async () => {
      const env = await signEnvelope(alice.privateKey, 'x', {
        now: Date.now() - 400_000,
      });
      await expect(
        new SignatureService().verifyEnvelope(env),
      ).resolves.toMatchObject({ valid: false, reason: 'EXPIRED' });
    });
  });
});
