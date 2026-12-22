#!/usr/bin/env node
/**
 * Pteri SDK live demo — a step-by-step story for presentations.
 *
 *   npm run demo            press Enter to advance each step
 *   npm run demo -- --auto  run straight through (rehearsal / recording)
 *
 * Uses only the public @pteri/sdk API. Nothing touches the network.
 */
import { createInterface } from 'node:readline/promises';
import {
  generateMnemonic,
  MemoryNonceStore,
  PteriSigner,
  signEnvelope,
  verifyEnvelope,
  verifyMessage,
  walletFromMnemonic,
} from '../dist/esm/index.js';

// ── presentation helpers ───────────────────────────────────

const AUTO = process.argv.includes('--auto') || !process.stdin.isTTY;
const color = (code) => (s) => (process.stdout.isTTY ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = color('1');
const dim = color('2');
const violet = color('35');
const green = color('32');
const red = color('31');
const cyan = color('36');

const rl = AUTO ? null : createInterface({ input: process.stdin, output: process.stdout });
const pause = async () => {
  if (rl) await rl.question(dim('\n  ↵  next'));
};

let stepNo = 0;
async function step(title, subtitle) {
  await pause();
  stepNo++;
  console.log(`\n${violet('━'.repeat(64))}`);
  console.log(bold(`  ${stepNo}. ${title}`));
  if (subtitle) console.log(dim(`     ${subtitle}`));
  console.log(violet('━'.repeat(64)));
}
const code = (s) => console.log(cyan(`  › ${s}`));
const show = (label, value) => console.log(`    ${dim(label.padEnd(12))} ${value}`);
const ok = (label, extra = '') => console.log(`    ${green('✔')} ${label}${extra ? dim('  ' + extra) : ''}`);
const no = (label, extra = '') => console.log(`    ${red('✘')} ${label}${extra ? dim('  ' + extra) : ''}`);
const check = (valid, label, extra) => (valid ? ok : no)(label, extra);
const short = (s, n = 24) => (s.length > n * 2 ? `${s.slice(0, n)}…${s.slice(-8)}` : s);

// ── the story ──────────────────────────────────────────────

console.log(`\n${bold(violet('  Pteri'))} ${bold('— cryptographic proof for humans and AI agents')}`);
console.log(dim('  @pteri/sdk · zero dependencies · runs in Node, browsers, Deno, Bun, Workers'));

// 1. Wallet
await step('Create an identity on the device', 'No account, no server, no cloud. Just a seed phrase.');
code('const phrase = await generateMnemonic()');
code('const alice  = await PteriSigner.fromMnemonic(phrase)');
const phrase = await generateMnemonic(12);
const alice = await PteriSigner.fromMnemonic(phrase);
show('seed phrase', phrase.split(' ').slice(0, 3).join(' ') + dim(' … (12 words, stays with the user)'));
show('address', bold(alice.address));
show('path', alice.path);
show('private key', dim('non-extractable: not even our own code can read it'));

// 2. Restore
await step('Same phrase, same identity — on any device');
code('await walletFromMnemonic(phrase)');
const restored = await walletFromMnemonic(phrase);
check(restored.address === alice.address, 'restored address matches', restored.address);

// 3. Sign + verify
const message = 'I approve invoice #42 for $1,000';
await step('Sign a statement, verify it anywhere', 'Verification needs only: address + message + signature.');
code(`const sig = await alice.signMessage("${message}")`);
const sig = await alice.signMessage(message);
show('signature', short(sig));
code('await verifyMessage(alice.address, message, sig)');
check(await verifyMessage(alice.address, message, sig), 'valid — Alice signed exactly this');

// 4. Tampering
await step('Change anything and it fails', 'Message, signer, or a single bit of the signature.');
const mallory = await PteriSigner.generate();
check(await verifyMessage(alice.address, message.replace('1,000', '9,000'), sig), 'amount changed to $9,000');
check(await verifyMessage(mallory.address, message, sig), 'Mallory claims she signed it');
const bytes = Buffer.from(sig, 'base64url');
bytes[80] ^= 1;
check(await verifyMessage(alice.address, message, bytes.toString('base64url')), 'one bit flipped in the signature');

// 5. Replay problem
await step('The problem: replay', 'A valid signature can be captured and sent again… and again.');
let payouts = 0;
const naiveApi = async (req) => {
  if (await verifyMessage(req.address, req.message, req.signature)) payouts++;
};
const captured = { address: alice.address, message: 'pay Bob $50', signature: await alice.signMessage('pay Bob $50') };
for (let i = 0; i < 3; i++) await naiveApi(captured);
no(`naive API paid Bob ${payouts} times`, 'from one signature');

// 6. Envelopes
await step('The fix: replay-protected envelopes', 'Nonce + expiry (≤ 5 min) + audience, all inside the signature.');
code("const req = await signEnvelope(alice, payload, { audience: 'api.bank.example', ttlMs: 60_000 })");
const payload = JSON.stringify({ action: 'pay', to: 'Bob', amount: 50 });
const req = await signEnvelope(alice, payload, { audience: 'api.bank.example', ttlMs: 60_000 });
show('nonce', req.envelope.nonce);
show('expires', new Date(req.envelope.expiresAt).toLocaleTimeString());
show('audience', req.envelope.audience);

const nonces = new MemoryNonceStore();
const api = (body, opts = {}) => verifyEnvelope(body, { audience: 'api.bank.example', nonceStore: nonces, ...opts });
const report = (label, r) => check(r.valid, label, r.valid ? `signer ${short(r.signer, 10)}` : r.reason);

code('await verifyEnvelope(req, { audience, nonceStore })');
report('first request', await api(req));
report('same request replayed', await api(req));
report('sent to a different service', await verifyEnvelope(req, { audience: 'api.other.example' }));
const tampered = structuredClone(req);
tampered.envelope.payload = payload.replace('50', '5000');
report('amount edited in transit', await api(tampered));
const later = await signEnvelope(alice, payload, { audience: 'api.bank.example' });
report('used 2 minutes later', await api(later, { now: Date.now() + 120_000 }));

// 7. Agent
await step('An AI agent with its own identity', 'The agent signs each action; your API checks who asked for what.');
const agent = await PteriSigner.generate();
const action = await signEnvelope(agent, JSON.stringify({ tool: 'deploy', service: 'billing', version: '2.4.1' }), {
  audience: 'ci.example',
});
const r = await verifyEnvelope(JSON.parse(JSON.stringify(action)), { audience: 'ci.example', address: agent.address });
report(`deploy requested by agent ${short(agent.address, 10)}`, r);
const impostor = await verifyEnvelope(action, { audience: 'ci.example', address: mallory.address });
report('same request, but we expected a different agent', impostor);

// 8. Speed
await step('Fast enough for every request', 'All local. No network round trip, no per-signature fee.');
const N = 1000;
let t = performance.now();
const sigs = [];
for (let i = 0; i < N; i++) sigs.push(await alice.signMessage(`msg ${i}`));
const signMs = (performance.now() - t) / N;
t = performance.now();
for (let i = 0; i < N; i++) await verifyMessage(alice.address, `msg ${i}`, sigs[i]);
const verifyMs = (performance.now() - t) / N;
show('sign', `${bold(signMs.toFixed(3))} ms each  ${dim(`(${Math.round(1000 / signMs).toLocaleString()}/s)`)}`);
show('verify', `${bold(verifyMs.toFixed(3))} ms each  ${dim(`(${Math.round(1000 / verifyMs).toLocaleString()}/s)`)}`);
show('cost', `${bold('$0')} ${dim('— no cloud, no metering')}`);

await pause();
console.log(`\n${violet('━'.repeat(64))}`);
console.log(bold('  npm install @pteri/sdk'));
console.log(dim('  Also: pteri CLI · pteri-mcp for AI assistants · Flutter & .NET SDKs'));
console.log(`${violet('━'.repeat(64))}\n`);
rl?.close();
