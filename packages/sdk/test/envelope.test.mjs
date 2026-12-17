import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import * as pteri from '../dist/esm/index.js';

const T0 = 1_765_000_000_000;
const signer = await pteri.PteriSigner.generate();
const other = await pteri.PteriSigner.generate();

const make = (payload = '{"action":"transfer","amount":5}', opts = {}) =>
  pteri.signEnvelope(signer, payload, { now: T0, ...opts });

describe('createEnvelope', () => {
  test('defaults: v1, 60 s TTL, random 22-char nonce', () => {
    const e = pteri.createEnvelope('hi', { now: T0 });
    assert.equal(e.v, 1);
    assert.equal(e.expiresAt - e.timestamp, 60_000);
    assert.match(e.nonce, /^[A-Za-z0-9_-]{22}$/);
    assert.notEqual(pteri.createEnvelope('hi').nonce, pteri.createEnvelope('hi').nonce);
  });

  test('enforces TTL bounds and payload type', () => {
    assert.throws(() => pteri.createEnvelope('x', { ttlMs: 300_001 }), RangeError);
    assert.throws(() => pteri.createEnvelope('x', { ttlMs: 0 }), RangeError);
    assert.throws(() => pteri.createEnvelope({ a: 1 }), TypeError);
    assert.doesNotThrow(() => pteri.createEnvelope('x', { ttlMs: 300_000 }));
  });

  test('canonical form has a fixed key order', () => {
    const e = { payload: 'p', expiresAt: 2, timestamp: 1, nonce: 'n', audience: 'a', v: 1 };
    assert.equal(
      pteri.canonicalizeEnvelope(e),
      '{"v":1,"audience":"a","nonce":"n","timestamp":1,"expiresAt":2,"payload":"p"}',
    );
    delete e.audience;
    assert.equal(pteri.canonicalizeEnvelope(e), '{"v":1,"nonce":"n","timestamp":1,"expiresAt":2,"payload":"p"}');
  });
});

describe('verifyEnvelope', () => {
  test('accepts a fresh envelope and returns the payload + signer', async () => {
    const s = await make();
    const r = await pteri.verifyEnvelope(s, { now: T0 + 1_000 });
    assert.equal(r.valid, true);
    assert.equal(r.signer, signer.address);
    assert.equal(r.envelope.payload, '{"action":"transfer","amount":5}');
  });

  test('survives a JSON round trip (wire format)', async () => {
    const s = JSON.parse(JSON.stringify(await make()));
    assert.equal((await pteri.verifyEnvelope(s, { now: T0 })).valid, true);
  });

  test('accepts a private-key string as signer', async () => {
    const w = await pteri.generateWallet();
    const s = await pteri.signEnvelope(w.privateKey, 'x', { now: T0 });
    assert.equal(s.address, w.address);
    assert.equal((await pteri.verifyEnvelope(s, { now: T0 })).valid, true);
  });

  const reason = async (s, opts) => {
    const r = await pteri.verifyEnvelope(s, { now: T0, ...opts });
    assert.equal(r.valid, false);
    return r.reason;
  };

  test('EXPIRED after expiresAt + skew; ok within skew', async () => {
    const s = await make('x', { ttlMs: 10_000 });
    assert.equal((await pteri.verifyEnvelope(s, { now: T0 + 10_000 + 29_999 })).valid, true);
    assert.equal(await reason(s, { now: T0 + 10_000 + 30_000 }), 'EXPIRED');
    assert.equal(await reason(s, { now: T0 + 10_001, clockSkewMs: 0 }), 'EXPIRED');
  });

  test('NOT_YET_VALID when issued in the future beyond skew', async () => {
    const s = await make('x', { now: T0 + 31_000 });
    assert.equal(await reason(s, { now: T0 }), 'NOT_YET_VALID');
  });

  test('TTL_TOO_LONG when the verifier is stricter, or the signer cheated', async () => {
    const s = await make('x', { ttlMs: 120_000 });
    assert.equal(await reason(s, { maxTtlMs: 60_000 }), 'TTL_TOO_LONG');
    const cheat = structuredClone(s);
    cheat.envelope.expiresAt = cheat.envelope.timestamp + 3_600_000;
    assert.equal(await reason(cheat, { maxTtlMs: 9e9 }), 'TTL_TOO_LONG');
  });

  test('BAD_SIGNATURE for any edited field', async () => {
    const s = await make('x', { audience: 'api.example.com' });
    for (const [k, v] of [
      ['payload', 'y'],
      ['nonce', 'AAAAAAAAAAAAAAAAAAAAAA'],
      ['timestamp', T0 - 1],
      ['expiresAt', T0 + 59_999],
      ['audience', 'evil.example.com'],
    ]) {
      const t = structuredClone(s);
      t.envelope[k] = v;
      assert.equal(await reason(t), 'BAD_SIGNATURE', k);
    }
    const noAud = structuredClone(s);
    delete noAud.envelope.audience;
    assert.equal(await reason(noAud), 'BAD_SIGNATURE');
  });

  test('BAD_SIGNATURE when the claimed address is not the signer', async () => {
    const s = { ...(await make()), address: other.address };
    assert.equal(await reason(s), 'BAD_SIGNATURE');
  });

  test('AUDIENCE_MISMATCH and ADDRESS_MISMATCH', async () => {
    const s = await make('x', { audience: 'a.example' });
    assert.equal(await reason(s, { audience: 'b.example' }), 'AUDIENCE_MISMATCH');
    assert.equal(await reason(await make('x'), { audience: 'a.example' }), 'AUDIENCE_MISMATCH');
    assert.equal(await reason(s, { address: other.address }), 'ADDRESS_MISMATCH');
    assert.equal((await pteri.verifyEnvelope(s, { now: T0, audience: 'a.example', address: signer.address })).valid, true);
  });

  test('a plain message signature over the canonical bytes is NOT a valid envelope', async () => {
    const s = await make();
    const forged = { ...s, signature: await signer.signMessage(pteri.canonicalizeEnvelope(s.envelope)) };
    assert.equal(await reason(forged), 'BAD_SIGNATURE');
  });

  test('MALFORMED / UNSUPPORTED_VERSION, never throws', async () => {
    const s = await make();
    for (const bad of [null, 1, 'x', [], {}, { envelope: {} }, { ...s, signature: 'junk' }, { ...s, address: 42 }]) {
      assert.equal(await reason(bad), 'MALFORMED');
    }
    for (const patch of [{ nonce: 'short' }, { timestamp: 1.5 }, { payload: 7 }, { extra: 1 }, { audience: '' }]) {
      assert.equal(await reason({ ...s, envelope: { ...s.envelope, ...patch } }), 'MALFORMED', JSON.stringify(patch));
    }
    assert.equal(await reason({ ...s, envelope: { ...s.envelope, v: 2 } }), 'UNSUPPORTED_VERSION');
  });

  test('the result envelope carries no extra fields', async () => {
    const r = await pteri.verifyEnvelope(await make('x', { audience: 'a' }), { now: T0 });
    assert.deepEqual(Object.keys(r.envelope).sort(), ['audience', 'expiresAt', 'nonce', 'payload', 'timestamp', 'v']);
  });
});

describe('nonce store', () => {
  test('REPLAYED on second use; separate signers do not collide', async () => {
    const store = new pteri.MemoryNonceStore();
    const s = await make('x', { nonce: 'SAME_NONCE_1234567890' });
    const o = await pteri.signEnvelope(other, 'x', { now: T0, nonce: 'SAME_NONCE_1234567890' });
    assert.equal((await pteri.verifyEnvelope(s, { now: T0, nonceStore: store })).valid, true);
    assert.equal((await pteri.verifyEnvelope(s, { now: T0 + 1, nonceStore: store })).reason, 'REPLAYED');
    assert.equal((await pteri.verifyEnvelope(o, { now: T0, nonceStore: store })).valid, true);
  });

  test('forgeries are not recorded', async () => {
    const store = new pteri.MemoryNonceStore();
    const s = await make();
    const forged = structuredClone(s);
    forged.envelope.payload = 'evil';
    await pteri.verifyEnvelope(forged, { now: T0, nonceStore: store });
    assert.equal(store.size, 0);
    assert.equal((await pteri.verifyEnvelope(s, { now: T0, nonceStore: store })).valid, true);
  });

  test('expired entries are swept', async () => {
    const store = new pteri.MemoryNonceStore();
    assert.equal(store.checkAndSet('a', T0 + 10, T0), true);
    assert.equal(store.checkAndSet('a', T0 + 10, T0 + 5), false);
    assert.equal(store.checkAndSet('b', T0 + 5_000, T0 + 2_000), true);
    assert.equal(store.size, 1);
  });

  test('fails closed when full or when the store errors', async () => {
    const tiny = new pteri.MemoryNonceStore(1);
    assert.equal((await pteri.verifyEnvelope(await make(), { now: T0, nonceStore: tiny })).valid, true);
    assert.equal((await pteri.verifyEnvelope(await make(), { now: T0, nonceStore: tiny })).reason, 'NONCE_STORE_ERROR');
    const broken = { checkAndSet: async () => { throw new Error('redis down'); } };
    assert.equal((await pteri.verifyEnvelope(await make(), { now: T0, nonceStore: broken })).reason, 'NONCE_STORE_ERROR');
  });
});
