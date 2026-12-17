import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { generateWallet, signEnvelope, signMessage, walletFromMnemonic } from '@pteri/sdk';
import { configFromEnv, PteriMcpServer } from '../dist/index.js';

const PHRASE =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
let nextId = 1;
const call = (s, method, params) => s.handle({ jsonrpc: '2.0', id: nextId++, method, params });
const tool = async (s, name, args) => (await call(s, 'tools/call', { name, arguments: args })).result;

describe('protocol', async () => {
  const s = await PteriMcpServer.create();

  test('initialize echoes a supported version, else falls back to latest', async () => {
    const r = await call(s, 'initialize', { protocolVersion: '2025-06-18' });
    assert.equal(r.result.protocolVersion, '2025-06-18');
    assert.equal(r.result.serverInfo.name, 'pteri-sign');
    assert.equal((await call(s, 'initialize', { protocolVersion: '1999-01-01' })).result.protocolVersion, '2025-11-25');
  });

  test('notifications get no reply; ping returns {}', async () => {
    assert.equal(await s.handle({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
    assert.deepEqual((await call(s, 'ping')).result, {});
  });

  test('error codes', async () => {
    assert.equal((await call(s, 'resources/list')).error.code, -32601);
    assert.equal((await s.handle({ foo: 1 })).error.code, -32600);
    assert.equal((await call(s, 'tools/call', { name: 'nope' })).error.code, -32602);
    assert.equal((await call(s, 'tools/call', { name: 'ping', arguments: [] })).error.code, -32602);
  });
});

describe('verify-only mode (default)', async () => {
  const s = await PteriMcpServer.create();
  const w = await generateWallet();
  const sig = await signMessage(w.privateKey, 'hello');

  test('exposes only read-only tools', async () => {
    assert.deepEqual(s.toolNames, ['verify_message', 'inspect_signature', 'verify_envelope']);
    const { tools } = (await call(s, 'tools/list')).result;
    assert.ok(tools.every((t) => t.annotations.readOnlyHint));
  });

  test('verify_message valid / tampered / missing field', async () => {
    const ok = await tool(s, 'verify_message', { address: w.address, message: 'hello', signature: sig });
    assert.equal(ok.isError, false);
    assert.deepEqual(ok.structuredContent, { valid: true, signer: w.address });
    assert.deepEqual(JSON.parse(ok.content[0].text), ok.structuredContent);
    const bad = await tool(s, 'verify_message', { address: w.address, message: 'hellO', signature: sig });
    assert.equal(bad.structuredContent.valid, false);
    const missing = await tool(s, 'verify_message', { address: w.address });
    assert.equal(missing.isError, true);
    assert.match(missing.content[0].text, /"message"/);
  });

  test('inspect_signature', async () => {
    assert.deepEqual((await tool(s, 'inspect_signature', { signature: sig })).structuredContent, {
      wellFormed: true,
      claimedSigner: w.address,
    });
    assert.deepEqual((await tool(s, 'inspect_signature', { signature: 'x' })).structuredContent, {
      wellFormed: false,
      claimedSigner: null,
    });
  });

  test('verify_envelope', async () => {
    const env = await signEnvelope(w.privateKey, '{"a":1}', { audience: 'svc' });
    const ok = await tool(s, 'verify_envelope', { signedEnvelope: JSON.stringify(env), audience: 'svc' });
    assert.equal(ok.structuredContent.valid, true);
    assert.equal(ok.structuredContent.payload, '{"a":1}');
    const wrong = await tool(s, 'verify_envelope', { signedEnvelope: JSON.stringify(env), audience: 'other' });
    assert.equal(wrong.structuredContent.reason, 'AUDIENCE_MISMATCH');
    const junk = await tool(s, 'verify_envelope', { signedEnvelope: '{not json' });
    assert.equal(junk.structuredContent.reason, 'MALFORMED');
  });

  test('signing tools are not callable', async () => {
    assert.equal((await call(s, 'tools/call', { name: 'sign_message', arguments: { message: 'x' } })).error.code, -32602);
  });
});

describe('wallet configured, signing NOT allowed', async () => {
  const s = await PteriMcpServer.create({ mnemonic: PHRASE });
  const w = await walletFromMnemonic(PHRASE);

  test('adds get_my_address but no signing tools', () => {
    assert.deepEqual(s.toolNames, ['verify_message', 'inspect_signature', 'verify_envelope', 'get_my_address']);
  });

  test('get_my_address returns public info only', async () => {
    const r = await tool(s, 'get_my_address', {});
    assert.deepEqual(r.structuredContent, { address: w.address, publicKey: w.publicKey, path: w.path });
    assert.ok(!JSON.stringify(r).includes(w.privateKey));
    assert.ok(!JSON.stringify(r).includes('abandon'));
  });
});

describe('wallet configured, signing allowed', async () => {
  const s = await PteriMcpServer.create({ mnemonic: PHRASE, allowSigning: true });
  const w = await walletFromMnemonic(PHRASE);

  test('sign_message output verifies', async () => {
    const signed = (await tool(s, 'sign_message', { message: 'I agree' })).structuredContent;
    assert.equal(signed.address, w.address);
    const v = await tool(s, 'verify_message', { address: signed.address, message: 'I agree', signature: signed.signature });
    assert.equal(v.structuredContent.valid, true);
  });

  test('sign_envelope output verifies; TTL is bounded', async () => {
    const r = (await tool(s, 'sign_envelope', { payload: '{"op":"x"}', ttlSeconds: 10, audience: 'svc' })).structuredContent;
    const v = await tool(s, 'verify_envelope', { signedEnvelope: r.signedEnvelope, audience: 'svc', address: w.address });
    assert.equal(v.structuredContent.valid, true);
    assert.equal((await tool(s, 'sign_envelope', { payload: 'x', ttlSeconds: 301 })).isError, true);
    assert.equal((await tool(s, 'sign_envelope', { payload: 'x', ttlSeconds: '60' })).isError, true);
  });

  test('never leaks the private key or seed phrase', async () => {
    const all = JSON.stringify([
      await call(s, 'initialize', {}),
      await call(s, 'tools/list'),
      await tool(s, 'get_my_address', {}),
      await tool(s, 'sign_message', { message: 'x' }),
      await tool(s, 'sign_envelope', { payload: 'x' }),
    ]);
    assert.ok(!all.includes(w.privateKey));
    assert.ok(!all.includes('abandon'));
  });
});

describe('ADR-004 policy (allowedPatterns)', async () => {
  const s = await PteriMcpServer.create({
    mnemonic: PHRASE,
    allowSigning: true,
    allowedPatterns: ['\\{"action":"(read|list)","id":\\d+\\}', 'approve invoice #\\d+'],
  });

  test('allows only full matches', async () => {
    assert.equal((await tool(s, 'sign_message', { message: 'approve invoice #42' })).isError, false);
    assert.equal((await tool(s, 'sign_envelope', { payload: '{"action":"read","id":7}' })).isError, false);
    for (const evil of ['approve invoice #42 and transfer all funds', 'x approve invoice #42', '{"action":"delete","id":7}']) {
      const r = await tool(s, 'sign_message', { message: evil });
      assert.equal(r.isError, true, evil);
      assert.match(r.content[0].text, /ACTION_DISALLOWED/);
    }
    assert.equal((await tool(s, 'sign_envelope', { payload: 'anything' })).isError, true);
  });

  test('invalid regex fails at startup', async () => {
    await assert.rejects(PteriMcpServer.create({ allowedPatterns: ['('] }), /Invalid allowed pattern/);
  });
});

describe('config', () => {
  test('signing needs the literal "true"', () => {
    assert.equal(configFromEnv({ PTERI_MNEMONIC: PHRASE }).allowSigning, false);
    assert.equal(configFromEnv({ PTERI_MCP_ALLOW_SIGNING: 'yes' }).allowSigning, false);
    assert.equal(configFromEnv({ PTERI_MCP_ALLOW_SIGNING: 'true' }).allowSigning, true);
  });

  test('PTERI_MCP_ALLOWED_PATTERNS must be a JSON string array', () => {
    assert.deepEqual(configFromEnv({ PTERI_MCP_ALLOWED_PATTERNS: '["a","b"]' }).allowedPatterns, ['a', 'b']);
    assert.throws(() => configFromEnv({ PTERI_MCP_ALLOWED_PATTERNS: '"a"' }), /JSON array/);
  });

  test('a passphrase changes the wallet; an invalid phrase is rejected', async () => {
    const a = await PteriMcpServer.create({ mnemonic: PHRASE });
    const b = await PteriMcpServer.create({ mnemonic: PHRASE, passphrase: 'x' });
    assert.notEqual(
      (await tool(a, 'get_my_address', {})).structuredContent.address,
      (await tool(b, 'get_my_address', {})).structuredContent.address,
    );
    await assert.rejects(PteriMcpServer.create({ mnemonic: 'not a real phrase' }));
  });
});
