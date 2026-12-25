# @pteri/sdk

Sign messages and verify signatures in JavaScript and TypeScript. Works in **Node.js,
browsers, Deno, Bun and Cloudflare Workers**, on **Windows, macOS and Linux**, with
zero dependencies.

- **Sign:** prove that a person, server or AI agent approved an exact piece of text.
- **Verify:** check it anywhere, with no account, database or network request.
- **Envelopes:** signatures that expire in 5 minutes or less and can be limited to one use.
- **Approvals:** ask a person for a yes on their phone, and act only on their signed answer.

**Contents:** [Where do I run this?](#where-do-i-run-this) · [Quick start](#quick-start) ·
[Which function?](#which-function-do-i-need) · [Recipes](#recipes) ·
[Protect an API](#protect-an-api-with-envelopes) · [Ask a person](#ask-a-person-for-a-yes) · [API reference](#api-reference) ·
[Runtime support](#runtime-support) · [Troubleshooting](#troubleshooting) ·
[Signature format](#signature-format)

### Is this the right package?

| I want to… | Use |
|---|---|
| Sign or verify inside my JavaScript/TypeScript app | **`@pteri/sdk`** (this page) |
| Sign or verify by typing commands | [`@pteri/cli`](https://www.npmjs.com/package/@pteri/cli) |
| Let Claude, Cursor or another AI assistant verify or sign | [`@pteri/mcp`](https://www.npmjs.com/package/@pteri/mcp) |

---

## Where do I run this?

This is a **library**: you import it in your own code. It has no command of its own.

| Part | Where it belongs |
|---|---|
| **Signing** | Wherever the key's owner is: the user's device, or your agent or server if it signs as itself |
| **Verifying** | Anywhere, usually your server. It needs no secrets. |

Do not send a user's seed phrase to your server. Send only the address, message and signature.

### Words used on this page

| Word | Meaning | Share it? |
|---|---|---|
| **Seed phrase** (mnemonic) | 12 or 24 words that *are* the wallet | **Never** |
| **Private key** | Signs messages; made from the seed phrase | **Never** |
| **Address** | Public identity: `pt` + 40 characters | Yes |
| **Signature** | 128 characters proving that an address signed a message | Yes |
| **Envelope** | A signed message with an expiry time and a unique ID | Yes, with its intended recipient |

---

## Quick start

You need **Node.js 20 or newer** (22 or 24 recommended). Check with `node --version`.
The commands are the same on Windows, macOS and Linux.

**1. Create a project**

```sh
mkdir pteri-demo
cd pteri-demo
npm init -y
npm install @pteri/sdk
```

In PowerShell, if you see "running scripts is disabled", type `npm.cmd` instead of `npm`.

**2. Create a file called `demo.mjs`** (the `.mjs` ending matters)

```js
import { generateMnemonic, PteriSigner, verifyMessage } from '@pteri/sdk';

// Create a wallet. In a real app, show the phrase to the user once so they can write it down.
const phrase = await generateMnemonic();
const signer = await PteriSigner.fromMnemonic(phrase);
console.log('address:  ', signer.address);

// Sign
const message = 'I approve invoice #42';
const signature = await signer.signMessage(message);
console.log('signature:', signature);

// Verify: needs only the address, message and signature
console.log('original: ', await verifyMessage(signer.address, message, signature));
console.log('changed:  ', await verifyMessage(signer.address, 'I approve invoice #43', signature));
```

**3. Run it**

```sh
node demo.mjs
```

```text
address:   pt…
signature: …
original:  true
changed:   false
```

> **Always use `await`.** `verifyMessage` returns a Promise, and a Promise counts as
> true. `if (verifyMessage(…))` without `await` accepts **every** signature.

---

## Which function do I need?

| I want to… | Use |
|---|---|
| Create a new wallet | `generateMnemonic()`, then `PteriSigner.fromMnemonic()` |
| Load an existing wallet | `PteriSigner.fromMnemonic(phrase)` |
| Make a temporary key for tests | `PteriSigner.generate()` |
| Prove someone agreed to a text, with no expiry | `signer.signMessage()` and `verifyMessage()` |
| Authorise an **action** (API call, payment, deploy) | `signEnvelope()` and `verifyEnvelope()` |
| Accept each request only once | `verifyEnvelope()` with a `nonceStore` |
| Ask a person before you do something important | [`approvals.ask()`](#ask-a-person-for-a-yes) |
| Check that text looks like an address | `isAddress(text)` |

---

## Recipes

### Load a wallet from an environment variable

```js
import { PteriSigner } from '@pteri/sdk';

if (!process.env.PTERI_MNEMONIC) throw new Error('Set PTERI_MNEMONIC first');
const signer = await PteriSigner.fromMnemonic(process.env.PTERI_MNEMONIC);
console.log(signer.address);
```

For development, put it in a `.env` file, add `.env` to `.gitignore`, and run
`node --env-file=.env app.mjs`. This is the same in every shell:

```dotenv
PTERI_MNEMONIC="word1 word2 word3 …"
```

The SDK never reads environment variables itself. You pass the phrase in.

### Several addresses from one seed phrase

```js
const first = await PteriSigner.fromMnemonic(phrase, { index: 0 });
const second = await PteriSigner.fromMnemonic(phrase, { index: 1 });
const extra = await PteriSigner.fromMnemonic(phrase, { passphrase: 'my extra secret' });
```

These are three unrelated addresses. A wrong passphrase gives a different address, not an error.

### Check a phrase the user typed

```js
import { isValidMnemonic } from '@pteri/sdk';

if (!(await isValidMnemonic(input))) showError('Check the words and their order.');
```

### Sign an object

Sign text, and send that **same text**. Building the JSON again can change it and break the signature.

```js
const message = JSON.stringify({ invoice: 42, approved: true });
const signature = await signer.signMessage(message);
// send { address: signer.address, message, signature }
```

### Sign a file

```js
import { readFile } from 'node:fs/promises';

const signature = await signer.signMessage(await readFile('contract.pdf'));
```

`signMessage` and `verifyMessage` accept text or bytes (`Uint8Array`, including Node's `Buffer`).

### CommonJS (`require`)

```js
const { PteriSigner, verifyMessage } = require('@pteri/sdk');

async function main() {
  const signer = await PteriSigner.generate();
  const signature = await signer.signMessage('hello');
  console.log(await verifyMessage(signer.address, 'hello', signature)); // true
}
main();
```

### Browser

With a bundler such as Vite or webpack, install from npm and `import` as usual. Without one:

```html
<script type="module">
  import { PteriSigner } from 'https://cdn.jsdelivr.net/npm/@pteri/sdk@0.2.0/dist/esm/index.js';
  const signer = await PteriSigner.generate();
  document.body.textContent = signer.address;
</script>
```

The page must be on `https://` or `http://localhost`. Opening the file directly
(`file://`) or using plain `http://` may not work.

### TypeScript

Types are included. In `tsconfig.json`, use `"module": "NodeNext"` for Node, or
`"module": "ESNext"` with `"moduleResolution": "Bundler"` for bundlers.

```ts
import { verifyEnvelope, type VerifyEnvelopeResult } from '@pteri/sdk';

const result: VerifyEnvelopeResult = await verifyEnvelope(input);
if (result.valid) result.envelope.payload; // string
else result.reason;                        // 'EXPIRED' | 'BAD_SIGNATURE' | …
```

---

## Protect an API with envelopes

A plain signature never expires, so someone who copies it can send it again. An
envelope has a short lifetime, can name the service it is for, and has a unique ID (a
*nonce*) so your server can reject repeats.

This is a complete example. Install Express with `npm install express`.

**`server.mjs`**

```js
import express from 'express';
import { MemoryNonceStore, verifyEnvelope } from '@pteri/sdk';

// The addresses allowed to call this API
const ALLOWED = new Set((process.env.ALLOWED_ADDRESSES ?? '').split(','));
const nonceStore = new MemoryNonceStore(); // create once, not once per request

const app = express();
app.use(express.json());

app.post('/do', async (req, res) => {
  const result = await verifyEnvelope(req.body, { audience: 'api.example.com', nonceStore });
  if (!result.valid) return res.status(401).json({ error: result.reason });

  // A valid signature says WHO is asking. You decide whether they are ALLOWED.
  if (!ALLOWED.has(result.signer)) return res.status(403).json({ error: 'NOT_ALLOWED' });

  const action = JSON.parse(result.envelope.payload);
  res.json({ ok: true, action });
});

app.listen(3000, () => console.log('http://localhost:3000'));
```

**`client.mjs`**

```js
import { PteriSigner, signEnvelope } from '@pteri/sdk';

const signer = await PteriSigner.fromMnemonic(process.env.PTERI_MNEMONIC);
const signed = await signEnvelope(signer, JSON.stringify({ action: 'transfer', amount: 5 }), {
  audience: 'api.example.com', // must match the server
  ttlMs: 60_000,               // 60 seconds
});

const send = async () => {
  const res = await fetch('http://localhost:3000/do', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(signed),
  });
  console.log(res.status, await res.json());
};
await send(); // 200 { ok: true, action: { action: 'transfer', amount: 5 } }
await send(); // 401 { error: 'REPLAYED' }
```

**Run it.** Create a `.env` file. This is a public test wallet, so never use it for anything real:

```dotenv
PTERI_MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
ALLOWED_ADDRESSES=ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9
```

Then use two terminals. In a real system, the server would not have the phrase.

```sh
node --env-file=.env server.mjs
```

```sh
node --env-file=.env client.mjs
```

### Checklist for your server

- **Check who signed.** Anyone can create a wallet, so `valid: true` alone does not mean "allowed".
- **Pass `audience`**, or an envelope made for another service is accepted.
- **Pass `nonceStore`**, or the same envelope works repeatedly until it expires.
- **Read `result.envelope.payload`**, not a separate unsigned copy of the data.

### More than one server

`MemoryNonceStore` remembers only within one process and forgets when it restarts. With
several servers or serverless functions, share the memory. Example with the `redis` package:

```js
const nonceStore = {
  // Return true if the key is new, false if it was seen before
  async checkAndSet(key, expiresAt, now) {
    const ttl = Math.max(1, Math.ceil(expiresAt - now));
    return (await redis.set(key, '1', { PX: ttl, NX: true })) === 'OK';
  },
};
```

The check and the save must be one atomic operation. If the store throws, the envelope
is rejected with `NONCE_STORE_ERROR`.

### Why an envelope was rejected

`verifyEnvelope` never throws. It returns `{ valid: false, reason, signer }`:

| `reason` | Meaning | What to do |
|---|---|---|
| `MALFORMED` | Not a complete signed envelope | Send the whole object from `signEnvelope`, as an object and not a string |
| `UNSUPPORTED_VERSION` | Unknown envelope version | Update the SDK |
| `TTL_TOO_LONG` | Lifetime is above the limit | Use a shorter `ttlMs` |
| `NOT_YET_VALID` | Created in the future | Fix the clock on one of the computers |
| `EXPIRED` | Too old | Sign a new one |
| `AUDIENCE_MISMATCH` | Made for another service | Use the same `audience` on both sides |
| `ADDRESS_MISMATCH` | Not the signer you required | Check the `address` option |
| `BAD_SIGNATURE` | Changed after signing | Do not edit the envelope |
| `REPLAYED` | Already used | Sign a new one for each request |
| `NONCE_STORE_ERROR` | The nonce store failed or is full | Check your store |

On failure, `signer` is the *claimed* address or `null`. Do not trust it.

---

## Ask a person for a yes

Before your app or AI agent does something important, ask a person. They see the question in the
Pteri app, unlock their device and answer. The answer is signed for that exact question.

```js
const answer = await approvals.ask({
  to: 'boss@company.com',
  title: 'Pay salaries for December?',
  facts: { Amount: '₦12,400,000', Staff: '38' },
});

if (answer.approved) paySalaries();
```

> **Check `answer.approved`, not `answer`.** A denied answer is also an object, so `if (answer)` is always true.

### Set it up

A complete server with Express. Your service needs a key of its own, a public `https` address,
and somewhere to remember which phone belongs to which account.

```js
import express from 'express';
import { PteriApprovals, PteriSigner } from '@pteri/sdk';

const approvals = new PteriApprovals({
  signer: await PteriSigner.fromMnemonic(process.env.PTERI_MNEMONIC), // the same key every time
  name: 'Ada Foods',                      // what people see
  url: 'https://api.adafoods.example/pteri', // must reach the route below
  devices: {
    get: (account) => db.findDevice(account),              // { address, name } or null
    set: (account, device) => db.saveDevice(account, device),
  },
});

const app = express();
app.use(express.json());

// The Pteri app talks to these three: /pteri/devices, /pteri/requests and /pteri/answers
app.post('/pteri/:action', async (req, res) => {
  const { status, body } = await approvals.receive(req.params.action, req.body);
  res.status(status).json(body);
});

// In your security settings. `requireLogin` is your own login check.
app.post('/security/link-code', requireLogin, async (req, res) => {
  res.json({ code: await approvals.linkCode(req.user.email) });
});

app.listen(3000);
```

Show the code as a QR code, with any QR library, and add a button to copy it. On a phone, the person
opens **Apps** in the Pteri app and presses **Scan QR code**. On a computer, they paste the code.
They do this once. For a test on your own computer, `url` may be `http://localhost:3000/pteri`.

### Sign-in

The person types a number that only your sign-in screen shows, so a careless tap is not enough.

```js
const pending = await approvals.start({ to: user.email, title: 'Are you signing in?', kind: 'signin', ttlMs: 60_000 });
showOnSignInScreen(pending.number); // never send it anywhere else
const answer = await pending.answer;
if (answer.reported) alertSecurity(user); // the person says that it was not them
```

Ask for a password or another check first. On its own, this is one factor.

### Keep the proof

`answer.proof` shows who answered, and to exactly what. Store it. You can check it years later,
without any server:

```js
const result = await verifyApprovalProof(proof, { service: myAddress, person: bossAddress });
if (result.valid) console.log(result.approved, result.title, result.facts);
```

If the answer reached you **through somebody else's server**, always check the proof, and compare
`title` and `facts` with what you asked.

### What to know

- Whoever uses a link code can approve for that account. Show it only to that person, after they signed in.
- The tool that does the action should do the asking. If an AI agent holds the password itself, it can skip the question.
- Waiting questions live in the memory of one process. After a restart, ask again.
- The app asks for new questions while it is running. It cannot be woken yet when it is closed.

---

## API reference

Everything is imported from `@pteri/sdk`. Functions return a Promise unless marked *sync*.

### `PteriSigner`

The recommended way to sign. The private key cannot be read back out of it.

| Create with | Notes |
|---|---|
| `PteriSigner.fromMnemonic(phrase, options?)` | Rejects if the phrase is invalid |
| `PteriSigner.fromPrivateKey(key)` | 64 hex characters or 32 bytes |
| `PteriSigner.generate()` | Random and temporary: it cannot be backed up |

| Member | Type | Notes |
|---|---|---|
| `address` | string | `pt` + 40 hex characters |
| `publicKey` | string | 64 hex characters |
| `path` | string or undefined | Set when created from a phrase |
| `signMessage(message)` | Promise of string | 128-character signature |

**Wallet options**, all optional: `passphrase` (default `''`), `account` (default `0`), `index` (default `0`).

### Messages

| Function | Returns |
|---|---|
| `verifyMessage(address, message, signature)` | `true` or `false`. Never throws. |
| `signMessage(privateKey, message)` | Signature. Prefer `PteriSigner`. |
| `signerAddress(signature)` | Address inside a signature, **not verified**, or `null` |
| `parseSignature(signature)` *sync* | `{ publicKey, signature }` as bytes, or `null` |

### Envelopes

**`signEnvelope(signer, payload, options?)`** returns `{ envelope, address, signature }`,
ready to send as JSON. `signer` is a `PteriSigner` or a private key. `payload` must be a string.

| Option | Default | Meaning |
|---|---|---|
| `ttlMs` | `60000` | Lifetime in **milliseconds**, 1 to 300000 |
| `audience` | none | Service it is for, up to 256 characters |
| `nonce` | random | Unique ID. Set it only in tests. |
| `now` | current time | Clock in ms. Set it only in tests. |

**`verifyEnvelope(signed, options?)`** returns `{ valid: true, envelope, signer }` or
`{ valid: false, reason, signer }`.

| Option | Default | Meaning |
|---|---|---|
| `audience` | not checked | Require this exact audience |
| `address` | not checked | Require this signer |
| `nonceStore` | none | Accept each envelope only once |
| `clockSkewMs` | `30000` | Allowed clock difference. Also extends acceptance past expiry. |
| `maxTtlMs` | `300000` | Reject lifetimes longer than this |
| `now` | current time | Clock in ms. Set it only in tests. |

The verified `envelope` contains `v`, `payload`, `nonce`, `timestamp`, `expiresAt` and, if set, `audience`.

**`new MemoryNonceStore(maxEntries = 100000)`** is a nonce store for one process. When full, it rejects new envelopes.

**`createEnvelope(payload, options?)`**, **`canonicalizeEnvelope(envelope)`** and
**`createNonce()`** (all *sync*) are the lower-level parts.

### Approvals

**`new PteriApprovals(options)`**

| Option | Default | Meaning |
|---|---|---|
| `signer` | required | Your service's `PteriSigner`. Linked apps accept only this key. |
| `name` | required | Your service's name, up to 60 characters |
| `url` | required | Where the app reaches `receive()`. `https`, or `http` on this computer |
| `service` | host of `url` | Unique ID of your service |
| `devices` | in memory | `{ get(account), set(account, device) }`. May be async. |
| `nonceStore` | in memory | As for `verifyEnvelope` |
| `maxWaiting` | `5` | Most questions that one account can have waiting |

| Method | Returns |
|---|---|
| `linkCode(account, { ttlMs?, replace? })` | One-time code, valid for 10 minutes. Pass `replace: true` to change an account's phone. |
| `ask(options)` | The answer, when the person gives it or when time runs out |
| `start(options)` | At once: `{ id, number, expiresAt, answer, cancel() }`, where `answer` is a Promise |
| `receive(action, body)` | `{ status, body }` to send back to the app |

| `ask` option | Default | Meaning |
|---|---|---|
| `to` | required | The account from `linkCode` |
| `title` | required | The question, up to 120 characters |
| `facts` | none | Up to 12 labels (40 characters) with text values (200) |
| `requestedBy` | `name` | Who or what is asking |
| `kind` | `'task'` | `'signin'` makes the person type a number |
| `ttlMs` | 10 minutes | Time to answer, at most 24 hours |

**The answer:** `{ id, approved, status, reported, proof }`. `status` is `approved`, `denied`, `expired` or `cancelled`.

**Errors:** `PteriApprovalError` with `code` `NOT_LINKED`, `ALREADY_LINKED` or `TOO_MANY_WAITING`. Text that is
too long, or that has line breaks or invisible characters, throws `TypeError` or `RangeError`.

**`verifyApprovalProof(proof, { service, person })`** returns `{ valid: true, approved, title, facts, answeredAt }`
or `{ valid: false }`. Never throws.

### Wallets and seed phrases

| Function | Returns |
|---|---|
| `generateMnemonic(12 \| 24)` | New seed phrase, 24 words by default |
| `isValidMnemonic(phrase)` | `true` or `false` |
| `walletFromMnemonic(phrase, options?)` | `{ privateKey, publicKey, address, path }` |
| `walletFromPrivateKey(key)` | `{ privateKey, publicKey, address }` |
| `generateWallet()` | Same, with a new random key and no seed phrase |
| `addressFromPublicKey(key)` | Address |
| `isAddress(value)` *sync* | `true` for `pt` + 40 lower-case hex characters. Checks the format only. |

The `wallet…` and `generateWallet` functions return the private key as text. Use `PteriSigner` unless you need that.

### Low-level helpers

- **Seed phrases:** `mnemonicToSeed`, `mnemonicToEntropy`, `entropyToMnemonic`, `normalizeMnemonic` *(sync)*
- **Derivation:** `slip10DeriveEd25519`, `derivationPath` *(sync)*, `formatPath` *(sync)*
- **Encoding** *(sync)*: `hexToBytes`, `bytesToHex`, `bytesToBase64url`, `base64urlToBytes`
- **Constants:** `DEFAULT_APPROVAL_TTL_MS`, `MAX_APPROVAL_TTL_MS`, `PTERI_COIN_TYPE`, `ADDRESS_PREFIX`, `MESSAGE_PREFIX`, `ENVELOPE_PREFIX`, `SIGNATURE_BYTES`, `ENVELOPE_VERSION`, `MAX_ENVELOPE_TTL_MS`, `DEFAULT_ENVELOPE_TTL_MS`, `DEFAULT_CLOCK_SKEW_MS`
- **Types:** `Wallet`, `MnemonicWallet`, `DerivationOptions`, `MessageInput`, `ParsedSignature`, `Envelope`, `SignedEnvelope`, `CreateEnvelopeOptions`, `VerifyEnvelopeOptions`, `VerifyEnvelopeResult`, `EnvelopeErrorCode`, `NonceStore`, `PteriApprovalsOptions`, `AskOptions`, `ApprovalAnswer`, `ApprovalProof`, `PendingApproval`, `ApprovalErrorCode`, `DeviceStore`, `LinkedDevice`, `SignedText`, `VerifyProofResult`

---

## Runtime support

| Runtime | Version |
|---|---|
| Node.js | 20 or newer (early 20.x releases print a harmless `ExperimentalWarning`) |
| Deno, Bun, Cloudflare Workers | Current versions |
| Chrome / Edge | 137 or newer |
| Firefox | 129 or newer |
| Safari | 17 or newer |
| React Native | Not supported directly: it has no built-in WebCrypto |

The runtime must provide WebCrypto (`crypto.subtle`) with Ed25519.

---

## Troubleshooting

**`Cannot use import statement outside a module`**
Name the file `.mjs`, or add `"type": "module"` to `package.json`, or use [`require`](#commonjs-require).

**`Cannot find package '@pteri/sdk'`**
Run `npm install @pteri/sdk` in the folder that holds your code. A global install (`-g`) does not work for libraries.

**`@pteri/sdk needs WebCrypto`**
Update Node to 20 or newer. In a browser, use `https://` or `http://localhost`.

**Every signature is accepted**
An `await` is missing before `verifyMessage`.

**`verifyMessage` returns `false` unexpectedly**
The message must be identical, including spaces, line endings (Windows `\r\n` or `\n`) and JSON
key order. Also check the arguments are in the order address, message, signature.

**In browsers, `verifyMessage` is always `false`**
It returns `false` for any failure, including a browser without Ed25519. Check the [versions above](#runtime-support).

**`Invalid BIP39 mnemonic (bad word or checksum)`**
A word is wrong, missing or out of order. Extra spaces and capitals are fine.

**`privateKey must be 32 bytes of hex`**
You passed something else, perhaps a seed phrase. Use `PteriSigner.fromMnemonic()` for phrases.

**`payload must be a string`**
Wrap the object: `JSON.stringify(data)`.

**`ttlMs must be an integer in 1..300000`**
The value is in milliseconds, and the maximum is 5 minutes.

---

## Signature format

You need this only to build a compatible implementation.

```text
seed       = BIP39(seed phrase, passphrase)
privateKey = SLIP-0010 Ed25519 at m/44'/7337'/account'/0'/index'
address    = "pt" + first 40 hex characters of SHA-256(publicKey)
signature  = base64url( publicKey[32] + Ed25519( SHA-256(prefix + data) )[64] ), no padding
```

| | `prefix` | `data` |
|---|---|---|
| Message | `Pteri Signed Message:\n` | the message, UTF-8 |
| Envelope | `Pteri Signed Envelope:\n` | the canonical envelope JSON |

Canonical envelope JSON has no spaces and exactly this key order. `audience` is left out when not used:

```text
{"v":1,"audience":"…","nonce":"…","timestamp":…,"expiresAt":…,"payload":"…"}
```

**Test vector:** the phrase `abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about`
at index 0 gives address `ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9`. Signing `I approve invoice #42` gives:

```text
aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y8t2DnOsDLaj8uEohKwfmGry4GRpeCZPmcpDK9OcwUluJCvqetPYY2d_jqS8IMR2-yP0RqnnR4TtlcZVuZM3bAI
```

Pteri addresses do not match Bitcoin or Litecoin addresses made from the same seed phrase.

## Security

- Cryptography comes from the runtime's own WebCrypto. The seed-phrase and key-derivation code is tested against the official BIP39 and SLIP-0010 vectors.
- Prefer `PteriSigner` over passing private keys around as text.

## License

Apache-2.0
