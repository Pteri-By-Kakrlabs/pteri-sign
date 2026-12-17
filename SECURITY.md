# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
**Security → Report a vulnerability** on this repository, rather than in a
public issue. Include steps to reproduce and the affected package and version.

We aim to acknowledge reports within 3 business days and to agree a disclosure
timeline with you.

## Scope

In scope: `@pteri/sdk`, `@pteri/cli`, `@pteri/mcp` and the verification API in
this repository, in particular anything that lets someone

- produce a signature or envelope that verifies without the private key,
- replay an envelope outside the rules in [docs/SPEC.md](docs/SPEC.md),
- extract a seed phrase or private key (including through MCP tool output), or
- bypass the MCP signing policy (`PTERI_MCP_ALLOWED_PATTERNS`).

Out of scope: compromise of the user's own machine, seed phrases stored in
plain-text config by choice, and prompt injection against an MCP server running
with signing enabled and no allowlist (documented risk).

## Status

The code has not had an independent security audit yet.
