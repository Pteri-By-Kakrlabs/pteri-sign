import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';
import * as pteri from '../dist/esm/index.js';

const URL = 'https://bank.example/pteri';
const SERVICE = 'bank.example';
const PAY = { to: 'boss', title: 'Pay Lagos Steel?', facts: { Amount: '₦4,800,000' } };
const key = await pteri.PteriSigner.generate();
const sha = (text) => createHash('sha256').update(text).digest('hex');

/** Does what the Pteri app does. */
class Phone {
  static async create() {
    const phone = new Phone();
    phone.signer = await pteri.PteriSigner.generate();
    return phone;
  }
  send(bank, action, payload, options = {}) {
    return pteri
      .signEnvelope(options.signer ?? this.signer, JSON.stringify(payload), { audience: SERVICE, ...options })
      .then((envelope) => bank.receive(action, JSON.parse(JSON.stringify(envelope))));
  }
  async link(bank, code) {
    assert.match(code, /^pteri-connect:[\w-]{128}\.[\w-]+$/);
    assert.ok(code.length < 600, 'fits in a QR code that phones read easily');
    const [signature, text] = code.slice('pteri-connect:'.length).split('.');
    const message = Buffer.from(text, 'base64url').toString();
    assert.ok(await pteri.verifyMessage(key.address, message, signature));
    this.code = JSON.parse(message);
    return this.send(bank, 'devices', { type: 'pteri.device.v1', token: this.code.token, device: "Boss's phone" });
  }
  async inbox(bank) {
    const { status, body } = await this.send(bank, 'requests', { type: 'pteri.approval.fetch.v1' });
    assert.equal(status, 200);
    return body.requests;
  }
  answer(bank, signed, change = {}, options = {}) {
    const payload = {
      type: 'pteri.approval.answer.v1',
      request: JSON.parse(signed.message).id,
      requestHash: sha(signed.message),
      decision: 'approved',
      ...change,
    };
    return this.send(bank, 'answers', payload, options);
  }
}

async function setup(options = {}) {
  const bank = new pteri.PteriApprovals({ signer: key, name: 'Bank', url: URL, ...options });
  const phone = await Phone.create();
  assert.equal((await phone.link(bank, await bank.linkCode('boss'))).status, 200);
  return { bank, phone };
}
const refused = async (promise, error) => assert.deepEqual(await promise, { status: 400, body: { error } });

describe('PteriApprovals: ask and answer', () => {
  test('approve', async () => {
    const { bank, phone } = await setup();
    const asked = bank.ask({ ...PAY, requestedBy: 'Payroll' });
    let signed;
    while (!signed) [signed] = await phone.inbox(bank);
    assert.ok(await pteri.verifyMessage(key.address, signed.message, signed.signature));
    const request = JSON.parse(signed.message);
    assert.deepEqual(
      { ...request, id: 0, createdAt: 0, expiresAt: request.expiresAt - request.createdAt },
      {
        type: 'pteri.approval.request.v1', id: 0, service: SERVICE, to: phone.signer.address, kind: 'task', title: PAY.title,
        requestedBy: 'Payroll', facts: [{ label: 'Amount', value: '₦4,800,000' }], number: false, createdAt: 0, expiresAt: 600_000,
      },
    );
    assert.equal((await phone.answer(bank, signed)).status, 200);
    const answer = await asked;
    assert.equal(answer.approved, true);
    assert.equal(answer.status, 'approved');
    assert.equal((await phone.inbox(bank)).length, 0);
  });

  test('deny, expire and cancel are never approved', async () => {
    const { bank, phone } = await setup();
    const denied = await bank.start(PAY);
    await phone.answer(bank, (await phone.inbox(bank))[0], { decision: 'denied', reported: true });
    const { approved, status, reported } = await denied.answer;
    assert.deepEqual({ approved, status, reported }, { approved: false, status: 'denied', reported: true });

    const keepAlive = setTimeout(() => {}, 5_000);
    const expired = await bank.ask({ ...PAY, ttlMs: 20 });
    clearTimeout(keepAlive);
    assert.deepEqual([expired.approved, expired.status, expired.proof], [false, 'expired', null]);

    const pending = await bank.start(PAY);
    const [signed] = await phone.inbox(bank);
    pending.cancel();
    assert.deepEqual([(await pending.answer).approved, (await pending.answer).status], [false, 'cancelled']);
    await refused(phone.answer(bank, signed), 'NOT_WAITING');
  });

  test('sign-in needs the number from the screen, and the request does not contain it', async () => {
    const { bank, phone } = await setup();
    for (const right of [true, false]) {
      const pending = await bank.start({ to: 'boss', title: 'Are you signing in?', kind: 'signin' });
      assert.match(pending.number, /^[1-9]\d$/);
      const [signed] = await phone.inbox(bank);
      const request = JSON.parse(signed.message);
      assert.equal(request.number, true);
      assert.equal(Object.values(request).includes(pending.number), false);
      await phone.answer(bank, signed, { number: right ? pending.number : '00' });
      assert.equal((await pending.answer).approved, right);
    }
    const pending = await bank.start({ to: 'boss', title: 'Are you signing in?', kind: 'signin' });
    await phone.answer(bank, (await phone.inbox(bank))[0]);
    assert.equal((await pending.answer).approved, false, 'no number at all');
  });
});

describe('PteriApprovals: cheating', () => {
  test('forged, changed, repeated and misdirected answers are refused', async () => {
    const { bank, phone } = await setup();
    const thief = await Phone.create();
    const pending = await bank.start(PAY);
    const [signed] = await phone.inbox(bank);

    await refused(thief.answer(bank, signed), 'NOT_WAITING');
    await refused(phone.answer(bank, signed, { requestHash: sha(signed.message + ' ') }), 'WRONG_TEXT');
    await refused(phone.answer(bank, signed, { decision: 'yes' }), 'WRONG_DECISION');
    await refused(phone.answer(bank, signed, { request: 'nope' }), 'NOT_WAITING');
    await refused(phone.answer(bank, signed, { type: 'pteri.device.v1' }), 'WRONG_TYPE');
    await refused(phone.answer(bank, signed, {}, { audience: 'other.example' }), 'AUDIENCE_MISMATCH');
    await refused(phone.answer(bank, signed, {}, { now: Date.now() - 200_000 }), 'EXPIRED');
    const envelope = await pteri.signEnvelope(phone.signer, JSON.stringify({ decision: 'denied' }), { audience: SERVICE });
    envelope.envelope.payload = JSON.stringify({ decision: 'approved' });
    await refused(bank.receive('answers', envelope), 'BAD_SIGNATURE');
    for (const junk of [null, undefined, 5, 'x', [], {}, { envelope: {} }]) await refused(bank.receive('answers', junk), 'MALFORMED');
    assert.equal((await bank.receive('__proto__', {})).status, 404);

    const results = await Promise.all(Array.from({ length: 5 }, () => phone.answer(bank, signed)));
    assert.equal(results.filter((r) => r.status === 200).length, 1, 'only one answer counts');
    assert.equal((await pending.answer).approved, true);
  });

  test('strangers see nothing and leave nothing behind', async () => {
    const nonceStore = new pteri.MemoryNonceStore();
    const { bank, phone } = await setup({ nonceStore });
    await bank.start(PAY);
    const thief = await Phone.create();
    assert.deepEqual(await thief.inbox(bank), []);
    assert.equal(nonceStore.size, 0);

    const copy = await pteri.signEnvelope(phone.signer, '{"type":"pteri.approval.fetch.v1"}', { audience: SERVICE });
    assert.equal((await bank.receive('requests', copy)).body.requests.length, 1);
    await refused(bank.receive('requests', copy), 'REPLAYED');
  });

  test('a link code works once, expires, and cannot replace a linked app by accident', async () => {
    const { bank, phone } = await setup();
    const thief = await Phone.create();
    await refused(thief.send(bank, 'devices', { type: 'pteri.device.v1', token: phone.code.token }), 'LINK_CODE_NOT_VALID');
    await refused(thief.send(bank, 'devices', { type: 'pteri.device.v1' }), 'LINK_CODE_NOT_VALID');
    await assert.rejects(bank.linkCode('boss'), { code: 'ALREADY_LINKED' });

    const old = await bank.linkCode('clerk');
    const newer = await bank.linkCode('clerk');
    await refused(thief.link(bank, old), 'LINK_CODE_NOT_VALID');
    assert.equal((await thief.link(bank, newer)).status, 200);

    const late = await bank.linkCode('late', { ttlMs: 1 });
    await new Promise((r) => setTimeout(r, 10));
    await refused(thief.link(bank, late), 'LINK_CODE_NOT_VALID');
  });

  test('replacing the app withdraws questions for the old one', async () => {
    const { bank, phone } = await setup();
    const pending = await bank.start(PAY);
    const [signed] = await phone.inbox(bank);
    const next = await Phone.create();
    await next.link(bank, await bank.linkCode('boss', { replace: true }));
    assert.equal((await pending.answer).status, 'cancelled');
    await refused(phone.answer(bank, signed), 'NOT_WAITING');
  });

  test('misleading or oversized text never reaches the person', async () => {
    const { bank } = await setup();
    const bad = ['', ' ', 'a\nb', 'a\u202Eb', 'a\u2066b', 'a\u200Bb', 'a\uD800b', 'a\u{E0041}b', 'x'.repeat(121), 5, null];
    for (const title of bad) await assert.rejects(bank.ask({ ...PAY, title }), /title/, JSON.stringify(title));
    await assert.rejects(bank.ask({ ...PAY, facts: { Amount: 5000 } }), TypeError);
    await assert.rejects(bank.ask({ ...PAY, facts: { Amount: '\u202E000,5' } }), TypeError);
    await assert.rejects(bank.ask({ ...PAY, facts: { ['x'.repeat(41)]: 'a' } }), RangeError);
    await assert.rejects(bank.ask({ ...PAY, facts: Object.fromEntries(Array.from({ length: 13 }, (_, i) => ['f' + i, 'a'])) }), RangeError);
    await assert.rejects(bank.ask({ ...PAY, ttlMs: 24 * 3_600_000 + 1 }), RangeError);
    await assert.rejects(bank.ask({ ...PAY, kind: 'other' }), TypeError);
    (await bank.start({ ...PAY, title: 'Pay Zoë 👨‍👩‍👧 ₦5?' })).cancel();
  });

  test('limits, unlinked accounts and unsafe addresses', async () => {
    const { bank } = await setup({ maxWaiting: 2 });
    await assert.rejects(bank.ask({ ...PAY, to: 'nobody' }), { code: 'NOT_LINKED' });
    const results = await Promise.allSettled([1, 2, 3, 4].map(() => bank.start(PAY)));
    assert.equal(results.filter((r) => r.status === 'fulfilled').length, 2);
    assert.equal(results.find((r) => r.status === 'rejected').reason.code, 'TOO_MANY_WAITING');
    results.forEach((r) => r.value?.cancel());

    const make = (url) => () => new pteri.PteriApprovals({ signer: key, name: 'Bank', url });
    assert.throws(make('http://bank.example'), /https/);
    assert.throws(make('http://localhost.evil.example'), /https/);
    assert.throws(make('javascript:alert(1)'), /https/);
    assert.doesNotThrow(make('http://localhost:4000'));
  });
});

describe('verifyApprovalProof', () => {
  test('proves later who answered, and to exactly what', async () => {
    const { bank, phone } = await setup();
    const pending = await bank.start(PAY);
    await phone.answer(bank, (await phone.inbox(bank))[0]);
    const proof = JSON.parse(JSON.stringify((await pending.answer).proof));
    const who = { service: key.address, person: phone.signer.address };

    const result = await pteri.verifyApprovalProof(proof, who);
    assert.deepEqual({ ...result, answeredAt: 0 }, { valid: true, approved: true, title: PAY.title, facts: PAY.facts, answeredAt: 0 });

    const other = await pteri.PteriSigner.generate();
    const change = (f) => { const p = structuredClone(proof); f(p); return p; };
    const bad = [
      [proof, { ...who, person: other.address }],
      [proof, { ...who, service: other.address }],
      [change((p) => (p.request.message = p.request.message.replace('4,800,000', '9,800,000'))), who],
      [change((p) => (p.answer.envelope.payload = p.answer.envelope.payload.replace('approved', 'denied'))), who],
      [change((p) => (p.answer.envelope.timestamp += 1)), who],
      [null, who],
      [{}, who],
    ];
    for (const [p, w] of bad) assert.deepEqual(await pteri.verifyApprovalProof(p, w), { valid: false });

    // A real answer to one question is no proof for another.
    const second = await bank.start({ ...PAY, title: 'Pay Eve?' });
    await phone.answer(bank, (await phone.inbox(bank))[0]);
    const mixed = { request: (await second.answer).proof.request, answer: proof.answer };
    assert.deepEqual(await pteri.verifyApprovalProof(mixed, who), { valid: false });
  });
});
