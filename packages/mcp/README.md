# @pteri/mcp

`pteri-mcp`: a [Model Context Protocol](https://modelcontextprotocol.io) server
that lets AI assistants and agents verify Pteri signatures, and optionally sign
with a local wallet under a policy. stdio transport, no dependencies beyond
[@pteri/sdk](../sdk).

| Tool | Available when | Description |
|---|---|---|
| `verify_message` | always | Verify address + message + signature |
| `inspect_signature` | always | Address a signature claims to come from (unverified) |
| `verify_envelope` | always | Verify a replay-protected envelope |
| `get_my_address` | `PTERI_MNEMONIC` set | Public address and path, no secrets |
| `sign_message` | `PTERI_MNEMONIC` **and** `PTERI_MCP_ALLOW_SIGNING=true` | Sign text |
| `sign_envelope` | same | Sign a payload in a short-lived envelope (preferred for actions) |

There is no wallet-creation tool, by design: it would put a seed phrase into the
model's context. Create wallets with `pteri new`.

## Configure (Claude Desktop and similar)

Verify-only:

```json
{
  "mcpServers": {
    "pteri": { "command": "npx", "args": ["-y", "@pteri/mcp"] }
  }
}
```

With signing:

```json
"env": {
  "PTERI_MNEMONIC": "word1 word2 …",
  "PTERI_PASSPHRASE": "",
  "PTERI_INDEX": "0",
  "PTERI_MCP_ALLOW_SIGNING": "true",
  "PTERI_MCP_ALLOWED_PATTERNS": "[\"approve invoice #\\\\d+\"]"
}
```

`PTERI_MCP_ALLOWED_PATTERNS` (ADR-004) is a JSON array of regular expressions.
When set, every `sign_message` / `sign_envelope` input must **fully** match one
of them or the call is refused with `ACTION_DISALLOWED` before the key is used.
The server prints a warning on stderr if signing is enabled without a policy.

> **Signing through an AI assistant is risky.** The seed phrase sits in plain
> text in the config file, and prompt injection could try to make the model
> sign something. Use a dedicated low-value wallet, set an allowlist, and
> approve each signing call yourself.

## Library use

```ts
import { PteriMcpServer, runStdio } from '@pteri/mcp';
runStdio(await PteriMcpServer.create({ mnemonic, allowSigning: true, allowedPatterns: ['approve #\\d+'] }));
```

License: Apache-2.0.
