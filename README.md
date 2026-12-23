# Pteri-Sign

Stateless, local-first message signing and verification for humans and AI
agents. Litecoin `signmessage` / `verifymessage` style, without a blockchain.

- **Users own their keys.** Wallets come from a BIP39 seed phrase and are created on the user's device. No server ever sees a private key.
- **Anyone can verify** with just an address, a message and a signature. No database, no config, no network.
- **Replay protection.** Envelopes bind a payload to a nonce and a validity window of at most 5 minutes.
- **SDKs for JavaScript, Python, Java/Kotlin, PHP, Flutter/Dart and .NET**, all byte-compatible: sign in a Flutter app, verify in ASP.NET or Node.

| Package | Registry | What it is |
|---|---|---|
| [`@pteri/sdk`](packages/sdk) | npm | JavaScript/TypeScript SDK. Zero dependencies; Node, Deno, Bun, Workers, browsers. |
| [`pteri-sdk`](packages/python) | PyPI (coming soon) | Python SDK. Python 3.10+ on Windows, macOS and Linux. |
| [`pteri_sdk`](packages/dart) | pub.dev (coming soon) | Flutter/Dart SDK. iOS, Android, web, desktop. |
| [`Pteri.Sdk`](packages/dotnet) | NuGet (coming soon) | .NET SDK. .NET Standard 2.0 + .NET 8: ASP.NET Core, MAUI, Unity, .NET Framework. |
| [`org.pteri:pteri-sdk`](packages/java) | Maven Central (coming soon) | Java and Kotlin SDK. Java 11+. |
| [`pteri/sdk`](packages/php) | Packagist (coming soon) | PHP SDK. PHP 8.1+: plain PHP, Laravel, Symfony, WordPress. |
| [`@pteri/cli`](packages/cli) | npm | `pteri` command-line wallet |
| [`@pteri/mcp`](packages/mcp) | npm | `pteri-mcp` Model Context Protocol server for AI assistants |
| this folder | none | Verify-only HTTP API (NestJS + Swagger) |

**New here?** Pick what you want to do:

| I want to… | Guide |
|---|---|
| Check that everything works, using only Docker | [TESTING.md](TESTING.md) |
| Sign and verify by typing commands | [Command line](packages/cli/README.md) |
| Add it to my code | [JavaScript](packages/sdk/README.md) · [Python](packages/python/README.md) · [Java / Kotlin](packages/java/README.md) · [PHP](packages/php/README.md) · [Flutter / Dart](packages/dart/README.md) · [.NET](packages/dotnet/README.md) |
| Connect an AI assistant | [MCP server](packages/mcp/README.md) |

All SDKs pass the same shared vectors in [`packages/sdk/test`](packages/sdk/test).

```ts
import { PteriSigner, verifyMessage } from '@pteri/sdk';

const signer = await PteriSigner.fromMnemonic(phrase);
const sig = await signer.signMessage('I approve invoice #42');
await verifyMessage(signer.address, 'I approve invoice #42', sig); // true
```

The byte-level format is specified in [docs/SPEC.md](docs/SPEC.md).

---

## How it works

```
seed phrase (12/24 words) + optional passphrase
        │  BIP39 (PBKDF2-HMAC-SHA512, 2048 rounds)
        ▼
64-byte seed
        │  SLIP-0010 Ed25519, path m/44'/7337'/0'/0'/index'
        ▼
private key ──► public key ──► address = "pt" + hex(SHA-256(pubkey)[0..20])
```

**Signing** (user's device):
`signature = base64url( publicKey[32] ‖ Ed25519( SHA-256("Pteri Signed Message:\n" + message) )[64] )`

**Verifying** (anywhere): extract the public key from the signature, check it hashes to the claimed address, then check the Ed25519 signature.

| | Litecoin | Pteri-Sign |
|---|---|---|
| Curve | secp256k1 (ECDSA) | Ed25519 (deterministic) |
| Public key in signature | Recovered from signature | Embedded (Ed25519 can't recover) |
| Seed phrase | BIP39 | BIP39 |
| Derivation | BIP32 | SLIP-0010 (Ed25519 equivalent) |
| Message prefix | `Litecoin Signed Message:\n` | `Pteri Signed Message:\n` |
| Address | `L…` / `ltc1…` | `pt` + 40 hex chars |

> Pteri wallets are **not** interchangeable with Litecoin or Bitcoin wallets. The same seed phrase gives different addresses here.

---

## Setup

Requires Node.js 22+ for development (the published packages support Node 20+).

```bash
npm install            # installs all workspaces
npm run build          # builds @pteri/sdk, then the API
npm run build:packages # builds sdk, cli and mcp
```

---

## Run the API

```bash
npm run start:dev                     # development (watch)
npm run start:prod                    # production (after build)
```

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | HTTP port |
| `NODE_ENV` | | `production` disables Swagger unless `SWAGGER=on` |
| `SWAGGER` | | `on` enables Swagger (including production); `off` disables it |
| `SWAGGER_USER` | | Basic Auth username for Swagger; required when enabled |
| `SWAGGER_PASSWORD` | | Basic Auth password for Swagger; required when enabled |
| `PTERI_AUDIENCE` | | If set, `/signature/verify-envelope` only accepts envelopes addressed to this audience |

Values can be set in a `.env` file in the project root (gitignored); it is loaded automatically at startup.

No wallet keys or seed phrases are needed. The server is verify-only.

### Endpoint

`POST /signature/verify`

```json
{ "address": "pt…", "message": "I approve invoice #42", "signature": "…" }
```

Response (always `200` for well-formed requests):

```json
{ "valid": true, "signer": "pt…" }
```

- `valid` is the only field to trust. `signer` is the address embedded in the signature (informational), or `null` if malformed.
- `400` if a field is missing, not a string, or too large.
- There is intentionally **no** `/sign` or key-generation endpoint.

`POST /signature/verify-envelope`

Body: a signed envelope from `signEnvelope()` / `pteri envelope`, optionally with `"expectedAddress": "pt…"`.
Response: `{ "valid": true, "signer", "payload", "expiresAt" }` or `{ "valid": false, "reason", "signer" }`.
A nonce is accepted once per server instance within its window (`REPLAYED` after that). With several instances behind a load balancer, use a shared `NonceStore` (see the SDK README).

### Swagger

Swagger is enabled when `SWAGGER=on`, including production, and requires Basic Auth credentials from `SWAGGER_USER` / `SWAGGER_PASSWORD` (startup fails if either is missing). Without `SWAGGER=on`, it is enabled only in non-production; `SWAGGER=off` always disables it. The `/docs` UI, `/docs-json`, and `/docs-yaml` are all protected. Use HTTPS in production because Basic Auth is only base64-encoded.

Copy `.env.example` to a gitignored `.env` and set a strong password:

```dotenv
NODE_ENV=production
SWAGGER=on
SWAGGER_USER=docs
SWAGGER_PASSWORD=<long-random-password>
```

Run `npm run start:prod` or `docker compose up`, then open **http://localhost:3000/docs** and sign in. Compose passes `.env` via `env_file`; it is not copied into the image. The pre-filled example is a real signature, so *Try it out* returns `valid: true`.

---

## CLI and MCP server

See [packages/cli](packages/cli) and [packages/mcp](packages/mcp). From this repo:

```bash
npm run build:packages
npm run pteri -- new
npm run mcp
```

---

## Testing

You need only Docker. The commands are the same on Windows, macOS and Linux:

```sh
docker compose -f compose.test.yaml run --rm python   # or: javascript, java, php, dart, dotnet
docker compose -f compose.test.yaml up                # everything
```

[TESTING.md](TESTING.md) has the full guide, including how to run the tests without Docker.

Coverage includes:
- Official BIP39 (Trezor) and SLIP-0010 Ed25519 test vectors.
- Byte-for-byte compatibility vectors (`packages/sdk/test/vectors.json`) generated from the original `node:crypto` implementation.
- Tampering: altered message, signature, address, embedded key, every envelope field.
- Envelope expiry, clock skew, TTL limits, audience, replay and fail-closed nonce stores.
- The SDK build contains no Node-only APIs.
- No key or sign endpoints exist on the API; independent server instances agree.
- Secrets never appear in CLI or MCP output.

---

## Security

- **Dependencies:** `@pteri/sdk` has none. Crypto primitives are the platform's WebCrypto. The BIP39 English wordlist is vendored and its SHA-256 (`2f5eed53…dbda`) is checked on first use.
- **Coin type:** `PTERI_COIN_TYPE = 7337` is frozen in the SDK. Changing it changes every derived address.
- **Request size:** Express's default JSON limit is 100 KB. Raise it in `main.ts` to verify larger messages.
- **Not audited.** Get an independent review before production use. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Project layout

```
packages/
  sdk/      @pteri/sdk   isomorphic crypto core (BIP39, SLIP-0010, Ed25519, envelopes)
  cli/      @pteri/cli   pteri command-line wallet
  mcp/      @pteri/mcp   pteri-mcp MCP server
  python/   pteri-sdk    Python SDK
  java/     pteri-sdk    Java/Kotlin SDK
  php/      pteri/sdk    PHP SDK
  dart/     pteri_sdk    Flutter/Dart SDK
  dotnet/   Pteri.Sdk    .NET SDK (src/ + tests/)
src/        NestJS verify-only API (uses @pteri/sdk)
test/       API e2e tests
docs/       SPEC.md, PRD, SRS, ADRs
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

The SDKs and client tools in `packages/` are open source under Apache-2.0. Everything else in this repository, including the verification API (`src/`) and `docs/`, is proprietary. See [LICENSE](LICENSE).
