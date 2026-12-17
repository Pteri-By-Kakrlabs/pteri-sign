import { INestApplication } from '@nestjs/common';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { Test } from '@nestjs/testing';
import * as request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import {
  generateMnemonic,
  signEnvelope,
  signMessage,
  walletFromMnemonic,
  type MnemonicWallet,
} from '@pteri/sdk';

/**
 * Integration tests: the real AppModule over real HTTP, with wallets created
 * and messages signed client-side exactly as a user would.
 */
describe('Signature API (e2e)', () => {
  let app: INestApplication<App>;

  const message = 'I approve invoice #42 for $1,000';
  let user: MnemonicWallet;
  let other: MnemonicWallet;
  let signature: string;

  async function createApp(): Promise<INestApplication<App>> {
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();
    const a = moduleRef.createNestApplication<INestApplication<App>>();
    await a.init();
    return a;
  }

  beforeAll(async () => {
    // A user creates a wallet on their device…
    user = await walletFromMnemonic(await generateMnemonic(), {
      passphrase: 'my passphrase',
    });
    other = await walletFromMnemonic(await generateMnemonic());
    // …and signs locally. Only address + message + signature reach the server.
    signature = await signMessage(user.privateKey, message);
    app = await createApp();
  });

  afterAll(async () => {
    await app.close();
  });

  const verify = (body: unknown) =>
    request(app.getHttpServer())
      .post('/signature/verify')
      .send(body as object);

  describe('POST /signature/verify', () => {
    it('200 valid=true for a correctly signed message', async () => {
      const res = await verify({ address: user.address, message, signature });
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ valid: true, signer: user.address });
    });

    it('accepts an upper-case address', async () => {
      const res = await verify({
        address: user.address.toUpperCase(),
        message,
        signature,
      });
      expect(res.body.valid).toBe(true);
    });

    it('valid=false when the message was altered', async () => {
      const res = await verify({
        address: user.address,
        message: message.replace('1,000', '9,000'),
        signature,
      });
      expect(res.status).toBe(200);
      expect(res.body.valid).toBe(false);
    });

    it('valid=false when a different address is claimed', async () => {
      const res = await verify({ address: other.address, message, signature });
      expect(res.body).toEqual({ valid: false, signer: user.address });
    });

    it('valid=false when the signature bytes are altered', async () => {
      const bytes = Buffer.from(signature, 'base64url');
      bytes[50] ^= 0x01;
      const res = await verify({
        address: user.address,
        message,
        signature: bytes.toString('base64url'),
      });
      expect(res.body.valid).toBe(false);
    });

    it('valid=false (not 500) for a malformed signature', async () => {
      const res = await verify({
        address: user.address,
        message,
        signature: '!!!not-base64!!!',
      });
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ valid: false, signer: null });
    });

    it('valid=false for a signature over the wrong message prefix (raw Ed25519)', async () => {
      // A signature made without the "Pteri Signed Message" prefix must not verify.
      const { createPrivateKey, sign } = await import('node:crypto');
      const key = createPrivateKey({
        key: Buffer.concat([
          Buffer.from('302e020100300506032b657004220420', 'hex'),
          Buffer.from(user.privateKey, 'hex'),
        ]),
        format: 'der',
        type: 'pkcs8',
      });
      const raw = sign(null, Buffer.from(message), key);
      const forged = Buffer.concat([
        Buffer.from(user.publicKey, 'hex'),
        raw,
      ]).toString('base64url');
      const res = await verify({
        address: user.address,
        message,
        signature: forged,
      });
      expect(res.body.valid).toBe(false);
    });

    it.each([
      [{}, 'address'],
      [{ address: 'pt00' }, 'message'],
      [{ address: 'pt00', message: 'm' }, 'signature'],
      [{ address: 1, message: 'm', signature: 's' }, 'address'],
    ])('400 for bad body %p', async (body, field) => {
      const res = await verify(body);
      expect(res.status).toBe(400);
      expect(res.body.message).toContain(`"${field}"`);
    });

    it('rejects a body larger than the server limit', async () => {
      const res = await verify({
        address: user.address,
        message: 'x'.repeat(2 * 1024 * 1024),
        signature,
      });
      expect([400, 413]).toContain(res.status);
    });
  });

  describe('POST /signature/verify-envelope', () => {
    const verifyEnv = (body: unknown) =>
      request(app.getHttpServer())
        .post('/signature/verify-envelope')
        .send(body as object);

    it('accepts a fresh envelope once, then reports REPLAYED', async () => {
      const signed = await signEnvelope(user.privateKey, '{"invoice":42}');
      const first = await verifyEnv(signed);
      expect(first.status).toBe(200);
      expect(first.body).toMatchObject({
        valid: true,
        signer: user.address,
        payload: '{"invoice":42}',
      });
      const again = await verifyEnv(signed);
      expect(again.body).toMatchObject({ valid: false, reason: 'REPLAYED' });
    });

    it('rejects a tampered payload', async () => {
      const signed = await signEnvelope(user.privateKey, '{"amount":1}');
      signed.envelope.payload = '{"amount":1000}';
      const res = await verifyEnv(signed);
      expect(res.body).toMatchObject({ valid: false, reason: 'BAD_SIGNATURE' });
    });

    it('enforces expectedAddress', async () => {
      const signed = await signEnvelope(user.privateKey, 'x');
      const res = await verifyEnv({
        ...signed,
        expectedAddress: other.address,
      });
      expect(res.body).toMatchObject({
        valid: false,
        reason: 'ADDRESS_MISMATCH',
      });
    });

    it('200 MALFORMED for a junk object, 400 for a non-object', async () => {
      expect((await verifyEnv({ foo: 1 })).body).toMatchObject({
        valid: false,
        reason: 'MALFORMED',
      });
      const res = await request(app.getHttpServer())
        .post('/signature/verify-envelope')
        .set('Content-Type', 'application/json')
        .send('[1,2]');
      expect(res.status).toBe(400);
    });
  });

  describe('no key handling on the server', () => {
    it.each([
      ['post', '/signature/sign'],
      ['post', '/signature/keys'],
      ['get', '/signature/public-key'],
    ] as const)('%s %s does not exist', async (method, path) => {
      const res = await request(app.getHttpServer())[method](path).send({});
      expect(res.status).toBe(404);
    });
  });

  describe('statelessness', () => {
    it('a fresh, independent server instance verifies the same signature', async () => {
      const second = await createApp();
      try {
        const res = await request(second.getHttpServer())
          .post('/signature/verify')
          .send({ address: user.address, message, signature });
        expect(res.body).toEqual({ valid: true, signer: user.address });
      } finally {
        await second.close();
      }
    });
  });

  describe('Swagger document', () => {
    it('documents POST /signature/verify with request/response schemas', () => {
      const doc = SwaggerModule.createDocument(
        app,
        new DocumentBuilder().setTitle('Pteri-Sign').build(),
      );
      const op = doc.paths['/signature/verify']?.post;
      expect(op).toBeDefined();
      expect(Object.keys(doc.components?.schemas ?? {})).toEqual(
        expect.arrayContaining(['VerifyRequestDto', 'VerifyResponseDto']),
      );
    });

    it('the Swagger example signature actually verifies', async () => {
      const doc = SwaggerModule.createDocument(
        app,
        new DocumentBuilder().build(),
      );
      const props = (
        doc.components!.schemas!.VerifyRequestDto as {
          properties: Record<string, { example: string }>;
        }
      ).properties;
      const res = await verify({
        address: props.address.example,
        message: props.message.example,
        signature: props.signature.example,
      });
      expect(res.body.valid).toBe(true);
    });
  });
});
