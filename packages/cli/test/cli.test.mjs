// Runs the built CLI as a real child process, like a user would.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const BIN = fileURLToPath(new URL('../dist/index.js', import.meta.url));
const PHRASE =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

function pteri(args, env = {}, input) {
  const r = spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    input,
    env: { ...process.env, PTERI_MNEMONIC: '', PTERI_PASSPHRASE: '', ...env },
  });
  return { code: r.status, out: r.stdout, err: r.stderr };
}
const field = (out, name) => new RegExp(`${name}:\\s+(\\S+)`).exec(out)?.[1] ?? '';

test('new: 24 words that restore to the same address', () => {
  const created = pteri(['new']);
  assert.equal(created.code, 0);
  const phrase = /seed phrase: (.+)/.exec(created.out)[1].trim();
  assert.equal(phrase.split(' ').length, 24);
  const restored = pteri(['restore'], { PTERI_MNEMONIC: phrase });
  assert.equal(field(restored.out, 'address'), field(created.out, 'address'));
});

test('new 12: 12 words', () => {
  assert.equal(/seed phrase: (.+)/.exec(pteri(['new', '12']).out)[1].trim().split(' ').length, 12);
});

test('restore is stable for the BIP39 test phrase', () => {
  assert.equal(field(pteri(['restore'], { PTERI_MNEMONIC: PHRASE }).out, 'address'), 'ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9');
});

test('sign then verify; tampering exits 1', () => {
  const signed = pteri(['sign', 'hello pteri'], { PTERI_MNEMONIC: PHRASE });
  assert.equal(signed.code, 0);
  const address = field(signed.out, 'address');
  const sig = field(signed.out, 'signature');
  const ok = pteri(['verify', address, 'hello pteri', sig]);
  assert.equal(ok.out.trim(), 'VALID');
  assert.equal(ok.code, 0);
  const bad = pteri(['verify', address, 'hello pterj', sig]);
  assert.equal(bad.out.trim(), 'INVALID');
  assert.equal(bad.code, 1);
});

test('passphrase changes the address', () => {
  const a = field(pteri(['restore'], { PTERI_MNEMONIC: PHRASE }).out, 'address');
  const b = field(pteri(['restore'], { PTERI_MNEMONIC: PHRASE, PTERI_PASSPHRASE: 'x' }).out, 'address');
  assert.match(a, /^pt[0-9a-f]{40}$/);
  assert.notEqual(a, b);
});

test('refuses to sign without PTERI_MNEMONIC; never prints the phrase', () => {
  const res = pteri(['sign', 'hi']);
  assert.equal(res.code, 1);
  assert.match(res.err, /PTERI_MNEMONIC/);
  assert.doesNotMatch(pteri(['sign', 'hi'], { PTERI_MNEMONIC: PHRASE }).out, /abandon/);
});

test('envelope -> verify-envelope round trip (arg and stdin)', () => {
  const env = pteri(['envelope', '{"action":"deploy"}', '--ttl', '30', '--aud', 'ci'], { PTERI_MNEMONIC: PHRASE });
  assert.equal(env.code, 0, env.err);
  const signed = JSON.parse(env.out);
  assert.equal(signed.envelope.expiresAt - signed.envelope.timestamp, 30_000);
  assert.equal(signed.envelope.audience, 'ci');
  assert.doesNotMatch(env.out, /abandon/);

  const ok = pteri(['verify-envelope', env.out, '--aud', 'ci']);
  assert.equal(ok.code, 0, ok.out);
  assert.match(ok.out, /^VALID/);
  assert.equal(pteri(['verify-envelope', '-', '--aud', 'ci'], {}, env.out).code, 0);

  const wrongAud = pteri(['verify-envelope', env.out, '--aud', 'prod']);
  assert.equal(wrongAud.code, 1);
  assert.match(wrongAud.out, /AUDIENCE_MISMATCH/);

  signed.envelope.payload = '{"action":"destroy"}';
  assert.match(pteri(['verify-envelope', JSON.stringify(signed)]).out, /BAD_SIGNATURE/);
});

test('envelope rejects a TTL over 300 s', () => {
  const r = pteri(['envelope', 'x', '--ttl', '301'], { PTERI_MNEMONIC: PHRASE });
  assert.equal(r.code, 1);
  assert.match(r.err, /ttlMs/);
});

test('unknown command exits 1 with usage', () => {
  const r = pteri(['frobnicate']);
  assert.equal(r.code, 1);
  assert.match(r.err, /usage:/);
});
