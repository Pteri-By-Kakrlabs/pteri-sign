// The SDK agrees with the independently generated envelope vectors (shared by the Dart and .NET SDKs).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import * as pteri from '../dist/esm/index.js';

const vectors = JSON.parse(readFileSync(new URL('./envelope-vectors.json', import.meta.url), 'utf8'));

test('prefix matches', () => assert.equal(vectors.envelopePrefix, pteri.ENVELOPE_PREFIX));

for (const v of vectors.cases) {
  test(`envelope vector: ${v.name}`, async () => {
    const { envelope, address, signature } = v.signed;
    assert.equal(pteri.canonicalizeEnvelope(envelope), v.canonical);
    const signed = await pteri.signEnvelope(v.privateKey, envelope.payload, {
      nonce: envelope.nonce,
      now: envelope.timestamp,
      ttlMs: envelope.expiresAt - envelope.timestamp,
      audience: envelope.audience,
    });
    assert.deepEqual(signed, v.signed);
    const r = await pteri.verifyEnvelope(v.signed, { now: v.verifyAt, audience: envelope.audience });
    assert.equal(r.valid, true);
    assert.equal(r.signer, address);
    assert.ok(signature.length === 128);
  });
}
