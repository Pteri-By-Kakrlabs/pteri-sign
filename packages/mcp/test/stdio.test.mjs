// Runs pteri-mcp as a real child process over stdio, like an MCP client would.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { generateWallet, signMessage } from '@pteri/sdk';

const BIN = fileURLToPath(new URL('../dist/main.js', import.meta.url));
const PHRASE =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

class StdioClient {
  constructor(env) {
    this.buf = '';
    this.nextId = 1;
    this.waiters = new Map();
    this.lines = [];
    this.stderr = '';
    this.proc = spawn(process.execPath, [BIN], {
      env: { ...process.env, PTERI_MNEMONIC: '', PTERI_MCP_ALLOW_SIGNING: '', PTERI_MCP_ALLOWED_PATTERNS: '', ...env },
    });
    this.proc.stderr.on('data', (c) => (this.stderr += c));
    this.proc.stdout.setEncoding('utf8');
    this.proc.stdout.on('data', (c) => {
      this.buf += c;
      let nl;
      while ((nl = this.buf.indexOf('\n')) >= 0) {
        const line = this.buf.slice(0, nl);
        this.buf = this.buf.slice(nl + 1);
        this.lines.push(line);
        const msg = JSON.parse(line);
        this.waiters.get(msg.id)?.(msg);
      }
    });
  }
  request(method, params) {
    const id = this.nextId++;
    return new Promise((resolve) => {
      this.waiters.set(id, resolve);
      this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }
  write(line) {
    this.proc.stdin.write(line + '\n');
  }
  async handshake() {
    const init = await this.request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
    this.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }));
    return init;
  }
  close() {
    this.proc.kill();
  }
}

describe('verify-only', () => {
  let c;
  before(() => (c = new StdioClient({})));
  after(() => c.close());

  test('handshake + read-only tool list', async () => {
    const init = await c.handshake();
    assert.equal(init.result.protocolVersion, '2025-06-18');
    const r = await c.request('tools/list');
    assert.deepEqual(r.result.tools.map((t) => t.name), ['verify_message', 'inspect_signature', 'verify_envelope']);
  });

  test('verifies a signature made elsewhere', async () => {
    const w = await generateWallet();
    const signature = await signMessage(w.privateKey, 'contract v2');
    const ok = await c.request('tools/call', { name: 'verify_message', arguments: { address: w.address, message: 'contract v2', signature } });
    assert.deepEqual(ok.result.structuredContent, { valid: true, signer: w.address });
  });

  test('survives malformed input; responses keep request order', async () => {
    c.write('{this is not json');
    const ids = await Promise.all([c.request('ping'), c.request('tools/list'), c.request('ping')]);
    assert.deepEqual(ids.map((r) => r.id), [ids[0].id, ids[0].id + 1, ids[0].id + 2]);
    const idLines = c.lines.map((l) => JSON.parse(l).id).filter((id) => typeof id === 'number');
    assert.deepEqual(idLines, [...idLines].sort((a, b) => a - b));
  });

  test('stdout is JSON-RPC only', () => {
    for (const l of c.lines) assert.equal(JSON.parse(l).jsonrpc, '2.0');
  });
});

describe('wallet + signing', () => {
  let c;
  before(() => (c = new StdioClient({ PTERI_MNEMONIC: PHRASE, PTERI_MCP_ALLOW_SIGNING: 'true' })));
  after(() => c.close());

  test('signs and verifies; warns about missing policy on stderr; never leaks', async () => {
    await c.handshake();
    const signed = await c.request('tools/call', { name: 'sign_message', arguments: { message: 'I approve' } });
    const { address, signature } = signed.result.structuredContent;
    const v = await c.request('tools/call', { name: 'verify_message', arguments: { address, message: 'I approve', signature } });
    assert.equal(v.result.structuredContent.valid, true);
    assert.match(c.stderr, /WARNING/);
    assert.ok(!c.lines.join('\n').includes('abandon'));
  });
});

test('bad seed phrase exits 1 with a message on stderr', async () => {
  const p = spawn(process.execPath, [BIN], { env: { ...process.env, PTERI_MNEMONIC: 'nope nope' } });
  let err = '';
  p.stderr.on('data', (d) => (err += d));
  const code = await new Promise((r) => p.on('exit', r));
  assert.equal(code, 1);
  assert.match(err, /Invalid BIP39/);
});
