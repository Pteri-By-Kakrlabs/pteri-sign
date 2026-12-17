import { BadRequestException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { SignatureController } from './signature.controller';
import { SignatureService } from './signature.service';

describe('SignatureController', () => {
  let controller: SignatureController;
  const verify = jest.fn().mockResolvedValue({ valid: true, signer: 'pt00' });

  const verifyEnvelope = jest
    .fn()
    .mockResolvedValue({ valid: false, reason: 'EXPIRED', signer: null });

  beforeEach(async () => {
    verify.mockClear();
    verifyEnvelope.mockClear();
    const moduleRef = await Test.createTestingModule({
      controllers: [SignatureController],
      providers: [
        { provide: SignatureService, useValue: { verify, verifyEnvelope } },
      ],
    }).compile();
    controller = moduleRef.get(SignatureController);
  });

  it('passes address, message, signature to the service in order', async () => {
    const res = await controller.verify({
      address: 'a',
      message: 'm',
      signature: 's',
    });
    expect(verify).toHaveBeenCalledWith('a', 'm', 's');
    expect(res).toEqual({ valid: true, signer: 'pt00' });
  });

  it.each([
    ['address', { message: 'm', signature: 's' }],
    ['message', { address: 'a', signature: 's' }],
    ['signature', { address: 'a', message: 'm' }],
  ])('rejects missing %s', (field, body) => {
    expect(() => controller.verify(body as never)).toThrow(
      new BadRequestException(`"${field}" must be a non-empty string`),
    );
    expect(verify).not.toHaveBeenCalled();
  });

  it.each([123, null, {}, [], ''])('rejects non-string/empty value %p', (v) => {
    expect(() =>
      controller.verify({ address: v, message: 'm', signature: 's' } as never),
    ).toThrow(BadRequestException);
  });

  it('rejects fields over 1 MB', () => {
    const big = 'x'.repeat(1024 * 1024 + 1);
    expect(() =>
      controller.verify({ address: 'a', message: big, signature: 's' }),
    ).toThrow('"message" is too large');
  });

  it('rejects an undefined body', () => {
    expect(() => controller.verify(undefined as never)).toThrow(
      BadRequestException,
    );
  });

  describe('verify-envelope', () => {
    it('splits expectedAddress from the signed envelope', async () => {
      const body = {
        envelope: { v: 1 },
        address: 'pt1',
        signature: 's',
        expectedAddress: 'pt1',
      };
      await controller.verifyEnvelope(body as never);
      expect(verifyEnvelope).toHaveBeenCalledWith(
        { envelope: { v: 1 }, address: 'pt1', signature: 's' },
        { address: 'pt1' },
      );
    });

    it.each([undefined, null, [], 'x'])('rejects body %p', (b) => {
      expect(() => controller.verifyEnvelope(b as never)).toThrow(
        BadRequestException,
      );
    });

    it('rejects a non-string expectedAddress', () => {
      expect(() =>
        controller.verifyEnvelope({ expectedAddress: 5 } as never),
      ).toThrow('"expectedAddress" must be a non-empty string');
    });
  });
});
