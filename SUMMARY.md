# Pteri-Sign: current status

_Last updated: 17 Dec 2026_

Pteri-Sign is a local, dependency-free tool for signing and verifying messages with Ed25519 keys, for people and AI agents. It is one repo (`pteri-sign`) whose SDKs and client tools in `packages/` are open source under Apache-2.0; everything else is proprietary (see `LICENSE`). It has SDKs for JavaScript, Python, Flutter/Dart and .NET that share one format and one set of test vectors. The 140 JavaScript and API tests pass; the Dart and .NET test suites have not been run yet. Nothing is published yet.

## What's in the repo

| Part | Location | What it does |
|---|---|---|
| `@pteri/sdk` | `packages/sdk` | Core library: seed-phrase wallets, sign/verify, replay-protected envelopes. Runs in Node, Deno, Bun, Workers and browsers. |
| `pteri_sdk` | `packages/dart` | Flutter/Dart SDK, same features. iOS, Android, web, desktop. For pub.dev. |
| `Pteri.Sdk` | `packages/dotnet` | .NET SDK, same features. .NET Standard 2.0 + .NET 8. For NuGet. |
| `@pteri/cli` | `packages/cli` | `pteri` command: create and restore wallets, sign and verify messages and envelopes. |
| `@pteri/mcp` | `packages/mcp` | `pteri-mcp` server, so AI assistants can verify signatures and optionally sign under an allowlist. |
| API | `src/` | NestJS service with `POST /signature/verify` and `POST /signature/verify-envelope`. Holds no keys. Not published to npm. |

## Features

- **Wallets:** a 12- or 24-word seed phrase plus an optional passphrase produces keys. Addresses look like `pt` + 40 hex characters. The coin type is permanently 7337.
- **Signatures:** anyone can verify with just the address, message and signature. Byte-for-byte compatible with the original implementation.
- **Envelopes (ADR-003):** a signed payload with a nonce, an expiry of at most 300 s and an optional audience, so a captured signature can't be reused later or elsewhere. An optional nonce store rejects each envelope after its first use.
- **MCP signing allowlist (ADR-004):** an optional list of patterns that any text must fully match before the server will sign it.

## Docs and release setup

- `docs/SPEC.md`: the exact byte format. `packages/sdk/test/vectors.json`: test cases any other implementation must match.
- README files for the repo and each package, plus `LICENSE`, `NOTICE`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`.
- GitHub workflows: tests on Linux/Windows/macOS × Node 20/22/24 plus Deno and Bun (`ci.yml`), and a tag-triggered npm publish (`release.yml`).

## Not done yet

### Release setup
1. Run `npm install`, then `npm run test:all`, in `pteri-sign`.
2. Create the `pteri` organisation on npm.
3. Create the GitHub repo and push the `pteri-sign` folder only. The outer `Pteri-Sign` folder contains `terraform.tfstate` and `.temp_secret`.
4. Replace `OWNER` in `packages/*/package.json` with the GitHub username or org.
5. Add the `NPM_TOKEN` secret to the GitHub repo.
6. Publish: `git tag v0.1.0 && git push --tags`.

### Dart and .NET SDKs
- Not yet compiled or run: the authoring sandbox had no Dart/.NET toolchain. Reviewed line by line instead. First real run: `dart test` in `packages/dart` and `dotnet test packages/dotnet/Pteri.Sdk.sln`, or CI on the first push.
- Publishing: on pub.dev, enable automated publishing for tag pattern `dart-v{{version}}`, then push tag `dart-v0.1.0`. On NuGet, add the `NUGET_API_KEY` secret, then push tag `dotnet-v0.1.0`.
- Replace `OWNER` in `packages/dart/pubspec.yaml` and `packages/dotnet/src/Pteri.Sdk/Pteri.Sdk.csproj`.

### Untested
- The Docker build since the restructure.
- The SDK in a real browser (Deno and Bun pass).

### From the PRD, not built yet
- OS keychain storage (ADR-002).
- Human-approval signing prompt (US-07).
- Mandatory MCP signing allowlist (planned for 0.2.0).
- Independent security audit.

### Optional
- Register coin type 7337 on the SLIP-0044 list.
- Check whether the "Pteri" name is free to trademark.

## Recommended next steps

1. Publish 0.1.0 as experimental: the SDK plus a verify-only MCP server.
2. Build one demo: an agent signs an action envelope over MCP, an API verifies it, and a replay is rejected.
3. Release 0.2.0 with keychain storage, the mandatory allowlist, and JWK/did:key export.
4. Add examples for LangChain, the Vercel AI SDK and the OpenAI Agents SDK.
5. Get a security review, then launch the hosted quorum gateway.
