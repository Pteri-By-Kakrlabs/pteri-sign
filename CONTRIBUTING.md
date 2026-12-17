# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Setup

```bash
npm install
npm run build:packages
npm run test:all
```

Node 22+ for development. For the other SDKs: Dart 3.5+ (`cd packages/dart && dart pub get && dart test`) and the .NET 8 SDK (`dotnet test packages/dotnet/Pteri.Sdk.sln`).

## Ground rules

- **No runtime dependencies in `@pteri/sdk`.** It must keep working in browsers, Deno, Bun and Workers, so no `node:` imports, `Buffer` or `process` in `packages/sdk/src` (a test enforces this).
- **The wire format is frozen.** Anything that changes an address or a signature for existing inputs (`test/vectors.json`) is a breaking change and needs a new format version and an ADR in `docs/design/adr/`.
- **Security-sensitive changes** (key handling, verification, envelopes, MCP signing) need tests for the failure cases, not only the happy path.
- **Keep the SDKs in step.** A change to signing or verification behaviour lands in the JS, Dart and .NET SDKs together, and any new edge case becomes a case in `packages/sdk/test/envelope-vectors.json` or `vectors.json` so every SDK tests it.
- Keep the MCP server from ever returning a seed phrase or private key.
- Never describe Pteri as MFA or multi-factor authentication; it is single-factor cryptographic attestation.

## Pull requests

1. Add or update tests.
2. `npm run test:all` passes.
3. Add a line to `CHANGELOG.md` under "Unreleased".

By contributing you agree your contribution is licensed under Apache-2.0.

## Reporting security issues

Please don't open a public issue. See [SECURITY.md](SECURITY.md).
