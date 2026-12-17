# Changelog

All notable changes to the published packages. Versions follow [SemVer](https://semver.org).

## Unreleased

### pteri_sdk (Dart/Flutter) 0.1.0 — new
- Feature parity with `@pteri/sdk` 0.1.0, pure Dart on `cryptography` + `unorm_dart`. Runs on iOS, Android, web, desktop and the Dart VM.

### Pteri.Sdk (.NET) 0.1.0 — new
- Feature parity with `@pteri/sdk` 0.1.0 on BouncyCastle. .NET Standard 2.0 and .NET 8. Async nonce stores (`INonceStore`), thread-safe `MemoryNonceStore`, `PteriEnvelope.VerifyJsonAsync` for incoming requests.

### Shared
- `packages/sdk/test/envelope-vectors.json`: envelope vectors generated independently with `node:crypto`; all three SDKs test against them.
- CI jobs for Dart (VM + Chrome) and .NET (Linux, Windows, macOS); tag-based releases to pub.dev (`dart-v*`) and NuGet (`dotnet-v*`).

## 0.1.0 — first public release

### @pteri/sdk
- Isomorphic crypto core on WebCrypto, zero dependencies: BIP39, SLIP-0010 Ed25519, `pt` addresses, sign/verify. Byte-compatible with the original `node:crypto` implementation (see `test/vectors.json`).
- `PteriSigner` with a non-extractable signing key.
- Replay-protected envelopes (ADR-003): `signEnvelope`, `verifyEnvelope`, `MemoryNonceStore`, pluggable `NonceStore`.
- ESM + CommonJS builds with TypeScript types.

### @pteri/cli
- `pteri` CLI (moved from `scripts/pteri.ts`), plus `envelope` and `verify-envelope` commands.

### @pteri/mcp
- `pteri-mcp` server (moved from `src/mcp`), plus `verify_envelope` and `sign_envelope` tools.
- Optional signing allowlist `PTERI_MCP_ALLOWED_PATTERNS` (ADR-004).

### API
- Uses `@pteri/sdk`. New `POST /signature/verify-envelope`.
- Relicensed under Apache-2.0.
