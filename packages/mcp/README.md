# @pteri/mcp

`pteri-mcp` lets an AI assistant (Claude, Cursor, VS Code and others) **check Pteri
signatures**, and, only if you allow it, **sign** with a wallet on your computer. It
works on **Windows, macOS and Linux**.

It is a local [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server
that communicates over stdio.

**Contents:** [Where do I run this?](#where-do-i-run-this) ·
[Set up](#1-set-up-verify-only) · [Try it](#2-try-it) ·
[Allow signing](#3-allow-signing-optional) · [Signing rules](#4-limit-what-can-be-signed) ·
[Tool reference](#tool-reference) · [Settings](#settings) ·
[Troubleshooting](#troubleshooting) · [Use from code](#use-from-code)

### Is this the right package?

| I want to… | Use |
|---|---|
| Let an AI assistant verify or sign | **`@pteri/mcp`** (this page) |
| Sign or verify by typing commands | [`@pteri/cli`](https://www.npmjs.com/package/@pteri/cli) |
| Sign or verify inside my JavaScript/TypeScript app | [`@pteri/sdk`](https://www.npmjs.com/package/@pteri/sdk) |

---

## Where do I run this?

**You don't run it yourself.** You add a few lines to your AI app's settings file, and
the app starts `pteri-mcp` in the background when it needs it.

```text
your AI app  ──starts──►  pteri-mcp (on your computer)  ──►  verifies / signs
```

If you run `npx @pteri/mcp` in a terminal, it prints `pteri-mcp ready` and then seems to
hang. **That is normal**: it is waiting for an AI app to talk to it. Press `Ctrl+C` to stop.

---

## 1. Set up (verify only)

This needs no wallet and no secrets. Start here even if you want signing later.

**First, install Node.js 20 or newer** (22 or 24 recommended) from
[nodejs.org](https://nodejs.org), and check it with `node --version`. You do not need to
install this package: `npx` downloads it on first use.

Then follow the section for your app. Menu names can change between app versions.

### Claude Desktop

1. Open **Settings → Developer → Edit Config**. This shows a file called
   `claude_desktop_config.json`, normally here:

   | System | Location |
   |---|---|
   | Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
   | macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |

   Use the file that **Edit Config** opens, even if it is somewhere else.

2. Put this in the file and save.

   **Windows**

   ```json
   {
     "mcpServers": {
       "pteri": {
         "command": "cmd",
         "args": ["/c", "npx", "-y", "@pteri/mcp"]
       }
     }
   }
   ```

   **macOS / Linux**

   ```json
   {
     "mcpServers": {
       "pteri": {
         "command": "npx",
         "args": ["-y", "@pteri/mcp"]
       }
     }
   }
   ```

   If the file already has content, keep it and add only the `"pteri": { … }` part
   inside the existing `"mcpServers"`. Separate entries with commas.

3. **Quit Claude completely and open it again.** Closing the window is not enough: on
   Windows, right-click the tray icon and choose Quit; on macOS, press `Cmd+Q`.

### Claude Code

**macOS / Linux**

```bash
claude mcp add pteri -- npx -y @pteri/mcp
```

**Windows:** if your shell changes the `/c` part of an `add` command, use a project
file instead. Create `.mcp.json` in your project folder with the **Windows** JSON from
the Claude Desktop section.

Check it with `claude mcp list`, or type `/mcp` inside Claude Code.

### Cursor

Create `.cursor/mcp.json` in your project, or `mcp.json` in the `.cursor` folder of your
home folder for all projects. Use the same JSON as Claude Desktop for your system.

### VS Code

Create `.vscode/mcp.json` in your project. VS Code uses `servers`, not `mcpServers`:

```json
{
  "servers": {
    "pteri": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@pteri/mcp"]
    }
  }
}
```

If it does not start on Windows, use `"command": "cmd"` and `"args": ["/c", "npx", "-y", "@pteri/mcp"]`.

### Any other MCP app

| Setting | Windows | macOS / Linux |
|---|---|---|
| Transport | `stdio` | `stdio` |
| Command | `cmd` | `npx` |
| Arguments | `/c`, `npx`, `-y`, `@pteri/mcp` | `-y`, `@pteri/mcp` |

It cannot be added to services that accept only a web address (URL) for a remote server.

---

## 2. Try it

Paste this into your assistant. It is a real signature made with a public test wallet:

```text
Use the pteri verify_message tool to check this:
address: ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9
message: I approve invoice #42
signature: aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y8t2DnOsDLaj8uEohKwfmGry4GRpeCZPmcpDK9OcwUluJCvqetPYY2d_jqS8IMR2-yP0RqnnR4TtlcZVuZM3bAI
```

The tool returns `"valid": true`. Ask again with `#43` and it returns `"valid": false`.

### Test the server without an AI app

These commands send one request and print the tool list as JSON, then exit.

**macOS / Linux**

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | npx -y @pteri/mcp
```

**PowerShell**

```powershell
'{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | npx.cmd -y "@pteri/mcp"
```

**Command Prompt**

```bat
echo {"jsonrpc":"2.0","id":1,"method":"tools/list"}| npx -y @pteri/mcp
```

If this works but your AI app shows nothing, the problem is in the app's settings file.

---

## 3. Allow signing (optional)

> ### Read this first
> - The seed phrase is stored as **plain text** in the settings file.
> - Text the assistant reads (a web page, a document) could try to trick it into signing something.
>
> So: use a **new, separate, low-value wallet**, set [signing rules](#4-limit-what-can-be-signed),
> keep your app's approval prompt on for signing tools, and never commit the settings file to git.

**Step 1.** Create a wallet in your own terminal, not through the assistant:

```sh
npx @pteri/cli new
```

(PowerShell: `npx.cmd "@pteri/cli" new`.) Write the words down.

**Step 2.** Add an `env` block to your configuration. Example for **Windows**:

```json
{
  "mcpServers": {
    "pteri": {
      "command": "cmd",
      "args": ["/c", "npx", "-y", "@pteri/mcp"],
      "env": {
        "PTERI_MNEMONIC": "your twelve or twenty-four words here",
        "PTERI_MCP_ALLOW_SIGNING": "true",
        "PTERI_MCP_ALLOWED_PATTERNS": "[\"approve invoice #\\\\d+\"]"
      }
    }
  }
}
```

On **macOS / Linux** use `"command": "npx"` and `"args": ["-y", "@pteri/mcp"]`. The `env` block is the same.

**Step 3.** Fully restart the app, then ask: *"What is my Pteri address?"* It should match
the address from step 1.

**Step 4.** Ask: *"Sign the message `approve invoice #42` with Pteri."* This works. Asking it
to sign `approve everything` is refused with `ACTION_DISALLOWED`.

For the address without any signing, leave out `PTERI_MCP_ALLOW_SIGNING`.

---

## 4. Limit what can be signed

`PTERI_MCP_ALLOWED_PATTERNS` is a list of
[regular expressions](https://developer.mozilla.org/docs/Web/JavaScript/Guide/Regular_expressions).
The **whole** text must match at least one of them, or the server refuses before using the key.

| Pattern | Allows | Refuses |
|---|---|---|
| `approve invoice #\d+` | `approve invoice #42` | `approve invoice #42 and #43` |
| `deploy (staging\|test)` | `deploy staging` | `deploy production` |
| `\{"action":"deploy","service":"[a-z]+"\}` | `{"action":"deploy","service":"billing"}` | any other JSON |

Because the list is JSON inside JSON, the backslashes are awkward to write by hand. Let
Node do it. Save this as `patterns.mjs`, edit the patterns and run `node patterns.mjs`:

```js
const patterns = [
  String.raw`approve invoice #\d+`,
  String.raw`\{"action":"deploy","service":"[a-z]+"\}`,
];
console.log(JSON.stringify(JSON.stringify(patterns)));
```

Paste the complete output, including the outer quotes, as the value:

```json
"PTERI_MCP_ALLOWED_PATTERNS": "[\"approve invoice #\\\\d+\",\"\\\\{\\\"action\\\":\\\"deploy\\\",\\\"service\\\":\\\"[a-z]+\\\"\\\\}\"]"
```

- **An empty list `[]` allows everything**, the same as leaving it out. To block signing, remove `PTERI_MCP_ALLOW_SIGNING`.
- Literal `{ } ( ) [ ] . * + ? | ^ $ \` need a backslash. Other punctuation, such as `-` or `#`, must **not** have one.
- Avoid `.*`: it can let unexpected text through.
- Rules check the message or payload only, not the audience or lifetime.

---

## Tool reference

| Tool | Available when | Inputs | Returns |
|---|---|---|---|
| `verify_message` | always | `address`, `message`, `signature` | `valid`, `signer` |
| `inspect_signature` | always | `signature` | `wellFormed`, `claimedSigner` (**not verified**) |
| `verify_envelope` | always | `signedEnvelope` (JSON text), optional `audience`, `address` | `valid`, `signer`, `payload`, `expiresAt`, or `valid: false` and `reason` |
| `get_my_address` | wallet set | none | `address`, `publicKey`, `path` |
| `sign_message` | wallet set **and** signing allowed | `message` | `address`, `message`, `signature` |
| `sign_envelope` | wallet set **and** signing allowed | `payload`, optional `ttlSeconds` (1–300, default 60), `audience` | `signedEnvelope`, `address`, `expiresAt` |

- In `verify_message`, trust only `valid`. `signer` is the address inside the signature, even when `valid` is false.
- Prefer `sign_envelope` for actions: a plain signature never expires.
- `verify_envelope` does not remember past envelopes, so the same one passes until it expires.
  The service that acts on it should use a nonce store from [`@pteri/sdk`](https://www.npmjs.com/package/@pteri/sdk).
- Each text input can be up to 1 MB.
- There is deliberately no "create wallet" tool, because it would show your seed phrase to
  the AI model. No tool returns the seed phrase or private key.

**`verify_envelope` reasons:** `MALFORMED`, `UNSUPPORTED_VERSION`, `TTL_TOO_LONG`,
`NOT_YET_VALID` (clock problem), `EXPIRED`, `AUDIENCE_MISMATCH`, `ADDRESS_MISMATCH`,
`BAD_SIGNATURE` (changed after signing).

---

## Settings

All settings go in the `env` block and are read when the server starts. All values are text, so use quotes.

| Variable | Default | Meaning |
|---|---|---|
| `PTERI_MNEMONIC` | none | Seed phrase. Without it the server only verifies. |
| `PTERI_PASSPHRASE` | empty | The wallet's passphrase, if it has one |
| `PTERI_INDEX` | `0` | Which address of the wallet to use |
| `PTERI_MCP_ALLOW_SIGNING` | off | Must be exactly `true` to allow signing |
| `PTERI_MCP_ALLOWED_PATTERNS` | none | [Signing rules](#4-limit-what-can-be-signed), as a JSON list |

Put them in the settings file. Variables set in a terminal often do not reach apps you open from an icon.

---

## Troubleshooting

**Nothing happens when I run it in a terminal.** That is normal. See [Where do I run this?](#where-do-i-run-this)

**The tools do not appear**
1. Quit the app completely and reopen it.
2. Check the settings file is valid JSON: no missing or extra commas, and straight quotes `"`.
3. Run the [test command](#test-the-server-without-an-ai-app).
4. Read the app's MCP log. In Claude Desktop, look under Settings → Developer.

**`spawn npx ENOENT` or `npx is not recognized`**
On Windows, use the `cmd` version of the configuration. On any system, reopen the app after
installing Node. On macOS and Linux with nvm, the app may not find Node: run `which npx` and
`which node`. If using the full `npx` path as `command` is not enough, install the package with
`npm install -g @pteri/mcp`, run `npm root -g`, and point to it directly:

```json
"command": "/full/path/to/node",
"args": ["/full/path/from/npm-root/@pteri/mcp/dist/main.js"]
```

This also works on Windows. Write each backslash twice (`C:\\Users\\…`).

**The first start times out.** The first run downloads the package. Run the test command once, then restart the app.

**Only the three verify tools appear.** `PTERI_MNEMONIC` is missing or not inside `env`.

**`get_my_address` appears but no signing tools.** `PTERI_MCP_ALLOW_SIGNING` must be exactly `"true"`, in lower case.

**`ACTION_DISALLOWED`.** The text does not fully match any signing rule. Check spaces and capitals.

**`Invalid allowed pattern …` or `… is not valid JSON`.** Generate the value with the [script above](#4-limit-what-can-be-signed).

**`Invalid BIP39 mnemonic`.** A word in the seed phrase is wrong, missing or out of order.

**`Invalid path index`.** `PTERI_INDEX` must be a whole number such as `"0"`.

**`WARNING signing is enabled with no PTERI_MCP_ALLOWED_PATTERNS policy`.** The server works, but the assistant can sign any text. Add rules.

---

## Use from code

For building your own MCP host or tests:

```sh
npm install @pteri/mcp
```

```js
// server.mjs: a custom stdio server
import { PteriMcpServer, runStdio } from '@pteri/mcp';

const server = await PteriMcpServer.create({
  mnemonic: process.env.PTERI_MNEMONIC,
  allowSigning: true,
  allowedPatterns: [String.raw`approve invoice #\d+`],
});
runStdio(server); // stdout is reserved for the protocol: log with console.error
```

`create()` accepts `mnemonic`, `passphrase`, `accountIndex`, `allowSigning` and
`allowedPatterns`, all optional. It rejects if the phrase or a pattern is invalid.
`server.handle(message)` processes one JSON-RPC message without stdio, and
`server.toolNames` lists the active tools. The package is ESM; TypeScript types are included.

## Security

This software has not had an independent security audit.

## License

Apache-2.0
