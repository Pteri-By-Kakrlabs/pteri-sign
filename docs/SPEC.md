# Pteri signing specification, v1

This document defines the byte formats used by every Pteri implementation
(`@pteri/sdk`, `pteri-sdk` for Python, `org.pteri:pteri-sdk` for Java, `pteri/sdk` for PHP, `pteri_sdk` for Dart/Flutter, `Pteri.Sdk` for .NET, the CLI, the
MCP server, the HTTP API). An implementation in another language is compatible
if it reproduces [`vectors.json`](../packages/sdk/test/vectors.json) and
[`envelope-vectors.json`](../packages/sdk/test/envelope-vectors.json) exactly
and follows the envelope rules below.

All strings are UTF-8. `||` is byte concatenation. `hex()` is lower-case.

## 1. Keys

| Step | Rule |
|---|---|
| Seed phrase | BIP39, English wordlist, 12–24 words, checksum required. Normalise with NFKD, trim, lower-case, collapse whitespace to single spaces. |
| Seed | `PBKDF2-HMAC-SHA512(password = mnemonic, salt = "mnemonic" + NFKD(passphrase), 2048 iterations, 64 bytes)` |
| Private key | SLIP-0010 Ed25519 from the seed along `m/44'/7337'/account'/0'/index'` (all indices hardened). |
| Public key | Ed25519 public key (RFC 8032), 32 bytes. |

Raw-key wallets (no seed phrase) use any 32 random bytes as the private key.

`7337` is the Pteri coin type. It is permanently frozen (FR-01): changing it would change every address.

## 2. Address

```
address = "pt" || hex( SHA-256(publicKey) )[0..40]
```

42 characters, e.g. `ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9`. Verifiers
compare addresses case-insensitively.

## 3. Message signature

```
digest    = SHA-256( "Pteri Signed Message:\n" || message )
sig       = Ed25519-Sign(privateKey, digest)                  // 64 bytes, RFC 8032 (pure)
signature = base64url-nopad( publicKey[32] || sig[64] )       // 96 bytes -> 128 chars
```

Verification: decode (exactly 96 bytes), check that `address(publicKey)` equals
the claimed address, then `Ed25519-Verify(publicKey, digest, sig)`. Any error is
"invalid"; verification never throws.

Ed25519 cannot recover a public key from a signature, so it is embedded. The
prefix provides domain separation: a raw Ed25519 signature over the message, or
a signature from another protocol, does not verify.

## 4. Envelope (replay protection, ADR-003)

A signed envelope is a JSON object:

```json
{
  "envelope": {
    "v": 1,
    "audience": "api.example.com",
    "nonce": "q3Jv0dX6M1x8gYJk2bQe4w",
    "timestamp": 1765000000000,
    "expiresAt": 1765000060000,
    "payload": "{\"action\":\"transfer\",\"amount\":5}"
  },
  "address": "pt…",
  "signature": "…"
}
```

| Field | Rule |
|---|---|
| `v` | `1` |
| `payload` | string. Structured data is JSON-encoded by the caller. |
| `nonce` | 16–128 chars of `[A-Za-z0-9_-]`. Default: 16 random bytes, base64url (22 chars). |
| `timestamp` | issued-at, integer Unix epoch **milliseconds** |
| `expiresAt` | integer ms, `timestamp < expiresAt <= timestamp + 300000` |
| `audience` | optional, 1–256 chars. Omitted entirely when not used. |
| other fields | not allowed |

**Canonical form.** The signed string is the JSON serialisation of the envelope
with keys in this exact order and no whitespace, omitting `audience` if absent:

```
{"v":1,"audience":"…","nonce":"…","timestamp":…,"expiresAt":…,"payload":"…"}
```

(Standard JSON string escaping, as produced by ECMAScript `JSON.stringify`.)

**Signature.** As in §3 but with a different prefix, so a plain message signature
can never be presented as an envelope:

```
digest = SHA-256( "Pteri Signed Envelope:\n" || canonical )
```

**Verification order** (first failure wins; reason codes in brackets):

1. Structure, field types, signature decodes to 96 bytes, address is well formed [`MALFORMED`]
2. `v == 1` [`UNSUPPORTED_VERSION`]
3. `expiresAt - timestamp <= min(maxTtl, 300000)` [`TTL_TOO_LONG`]
4. `timestamp <= now + skew` [`NOT_YET_VALID`]
5. `now - skew < expiresAt` [`EXPIRED`]
6. If the verifier expects an audience, it must match exactly [`AUDIENCE_MISMATCH`]
7. If the verifier expects a signer, the address must match [`ADDRESS_MISMATCH`]
8. Signature valid for the claimed address [`BAD_SIGNATURE`]
9. Optional nonce store: `(signerAddress, nonce)` not seen before; remembered until `expiresAt + skew` [`REPLAYED`]; store failure [`NONCE_STORE_ERROR`]

Default clock skew is 30 000 ms. Nonces are recorded only after the signature
checks out, so forged envelopes cannot fill the store.

Without a nonce store, verification is fully stateless and an envelope can be
replayed only within its own window (≤ 5 min) and only to its audience.
