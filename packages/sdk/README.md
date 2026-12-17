# @pteri/sdk

Local-first message signing for humans and AI agents. Ed25519 signatures,
BIP39 seed-phrase wallets, and replay-protected envelopes, with **zero
dependencies**. Runs anywhere WebCrypto does: Node 20+, Deno, Bun, Cloudflare
Workers and modern browsers.

```bash
npm install @pteri/sdk
```

- **Users own their keys.** Wallets are created on the device. No server ever sees a private key.
- **Anyone can verify** with just an address, a message and a signature. No database, no network.
- **Replay protection built in.** Envelopes add a nonce and a validity window of at most 5 minutes.

## Quick start

```ts
import { generateMnemonic, PteriSigner, verifyMessage } from '@pteri/sdk';

const phrase = await generateMnemonic();               // 24 words; store offline
const signer = await PteriSigner.fromMnemonic(phrase); // private key is non-extractable

const signature = await signer.signMessage('I approve invoice #42');

// Anywhere else, with no key and no network:
await verifyMessage(signer.address, 'I approve invoice #42', signature); // true
```

## Replay-protected envelopes

A plain signature can be captured and presented again. For actions (an agent
calling an API, approving a payment), sign an envelope instead:

```ts
import { MemoryNonceStore, PteriSigner, signEnvelope, verifyEnvelope } from '@pteri/sdk';

// Agent side
const signed = await signEnvelope(signer, JSON.stringify({ action: 'transfer', amount: 5 }), {
  ttlMs: 60_000,               // default 60 s, max 300 s
  audience: 'api.example.com', // optional: only valid for this verifier
});
await fetch('https://api.example.com/do', { method: 'POST', body: JSON.stringify(signed) });

// Server side
const nonces = new MemoryNonceStore(); // one per process; see "Nonce stores" for clusters
const result = await verifyEnvelope(await req.json(), {
  audience: 'api.example.com',
  nonceStore: nonces,
});
if (!result.valid) return new Response(result.reason, { status: 401 }); // e.g. EXPIRED, REPLAYED
const action = JSON.parse(result.envelope.payload);
```

`verifyEnvelope` never throws. It checks structure, TTL, the time window (±30 s
clock skew by default), audience, expected signer, the signature and, if you
pass a store, that the nonce is new. Reason codes: `MALFORMED`,
`UNSUPPORTED_VERSION`, `TTL_TOO_LONG`, `NOT_YET_VALID`, `EXPIRED`,
`AUDIENCE_MISMATCH`, `ADDRESS_MISMATCH`, `BAD_SIGNATURE`, `REPLAYED`,
`NONCE_STORE_ERROR`.

### Nonce stores

Without a store, verification is fully stateless: an envelope can be replayed
only to its audience and only until it expires. To reject every duplicate, pass
a `NonceStore`. `MemoryNonceStore` works for a single process. For several
instances, implement the one-method interface over a shared store:

```ts
import type { NonceStore } from '@pteri/sdk';

const redisNonces: NonceStore = {
  async checkAndSet(key, expiresAt, now) {
    // SET key 1 PX ttl NX -> "OK" if new, null if seen
    return (await redis.set(key, '1', { PX: Math.max(1, expiresAt - now), NX: true })) === 'OK';
  },
};
```

If the store throws, verification fails closed with `NONCE_STORE_ERROR`.

## API

All crypto functions are `async`.

### Wallets

| Function | Returns |
|---|---|
| `generateMnemonic(12 \| 24 = 24)` | New BIP39 seed phrase |
| `isValidMnemonic(phrase)` | Words and checksum valid |
| `walletFromMnemonic(phrase, { passphrase?, account?, index? })` | `{ privateKey, publicKey, address, path }` |
| `generateWallet()` / `walletFromPrivateKey(hex \| bytes)` | `{ privateKey, publicKey, address }` (no seed phrase) |
| `addressFromPublicKey(hex \| bytes)` | `"pt" + 40 hex` |
| `isAddress(value)` | Sync format check |

### Signing and verifying

| Function | Notes |
|---|---|
| `PteriSigner.fromMnemonic(phrase, opts?)` / `.fromPrivateKey(key)` / `.generate()` | Holds a **non-extractable** WebCrypto key. Has `address`, `publicKey`, `path`, `signMessage()`. Preferred. |
| `signMessage(privateKey, message)` | `message` is a string or `Uint8Array`. Returns a 128-char base64url signature. |
| `verifyMessage(address, message, signature)` | `true`/`false`. Never throws. |
| `signerAddress(signature)` | Address embedded in a signature, **unverified**. |
| `parseSignature(signature)` | `{ publicKey, signature }` bytes, or `null`. |

### Envelopes

| Function | Notes |
|---|---|
| `signEnvelope(signer \| privateKey, payload, { ttlMs?, audience?, nonce?, now? })` | Returns `{ envelope, address, signature }` (plain JSON, send as-is). |
| `verifyEnvelope(signed, { now?, maxTtlMs?, clockSkewMs?, audience?, address?, nonceStore? })` | `{ valid: true, envelope, signer }` or `{ valid: false, reason, signer }` |
| `createEnvelope(payload, opts)` / `canonicalizeEnvelope(envelope)` | Lower-level building blocks |
| `MemoryNonceStore(maxEntries = 100_000)` | In-process nonce store; fails closed when full |

### Low level

`mnemonicToSeed`, `mnemonicToEntropy`, `entropyToMnemonic`,
`slip10DeriveEd25519`, `hexToBytes`, `bytesToHex`, `bytesToBase64url`,
`base64urlToBytes`, and the constants `PTERI_COIN_TYPE`, `MESSAGE_PREFIX`,
`ENVELOPE_PREFIX`, `MAX_ENVELOPE_TTL_MS`.

## Format

```
seed phrase + passphrase --BIP39--> seed --SLIP-0010 m/44'/7337'/a'/0'/i'--> Ed25519 key
address   = "pt" + hex(SHA-256(publicKey))[0..40]
signature = base64url(publicKey[32] || Ed25519(SHA-256("Pteri Signed Message:\n" + message))[64])
```

The full byte-level specification, including envelopes, is in
[docs/SPEC.md](../../docs/SPEC.md). Compatibility vectors are in
[test/vectors.json](test/vectors.json).

Pteri wallets are **not** Bitcoin or Litecoin wallets: the same seed phrase gives
different keys here.

## Runtime support

Requires `globalThis.crypto.subtle` with Ed25519: Node 20+, Deno 1.x+, Bun,
Cloudflare Workers, Chrome 137+, Firefox 129+, Safari 17+. In browsers,
WebCrypto is only available in secure contexts (HTTPS or localhost). ESM and
CommonJS builds are included, with TypeScript types.

## Security

- The crypto primitives are the platform's own WebCrypto implementation. The SDK
  adds only encoding, BIP39 and SLIP-0010 glue, checked against the official test vectors.
- Prefer `PteriSigner` over passing private-key strings: its key cannot be exported.
- `signerAddress()` is informational. Trust only `verifyMessage()` / `verifyEnvelope()`.
- Not yet independently audited. See [SECURITY.md](../../SECURITY.md) to report issues.

## License

Apache-2.0
