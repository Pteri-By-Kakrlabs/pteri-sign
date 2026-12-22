# @pteri/cli

`pteri` is a command you type in a terminal to create a wallet, sign text and
check signatures. It works on **Windows, macOS and Linux**. Everything happens on
your own computer: it makes no network requests and saves no files.

**Contents:** [Where do I run this?](#where-do-i-run-this) ·
[Install](#1-install) · [5-minute tutorial](#2-five-minute-tutorial) ·
[Use your own wallet](#3-use-your-own-wallet) · [Envelopes](#4-envelopes-signatures-that-expire) ·
[Command reference](#command-reference) · [Scripts and CI](#scripts-and-ci) ·
[Troubleshooting](#troubleshooting)

### Is this the right package?

| I want to… | Use |
|---|---|
| Sign or verify by typing commands, or in a shell script | **`@pteri/cli`** (this page) |
| Sign or verify inside my JavaScript/TypeScript app | [`@pteri/sdk`](https://www.npmjs.com/package/@pteri/sdk) |
| Let Claude, Cursor or another AI assistant verify or sign | [`@pteri/mcp`](https://www.npmjs.com/package/@pteri/mcp) |

---

## Where do I run this?

In a **terminal**, from any folder. You do not need a project or a `package.json`.

| System | Open this | Follow the blocks marked |
|---|---|---|
| Windows | Start menu → **PowerShell** or **Terminal** | **PowerShell** |
| Windows | Start menu → **Command Prompt** (`cmd`) | **Command Prompt** |
| Windows | Git Bash or WSL | **macOS / Linux** |
| macOS | Applications → Utilities → **Terminal** | **macOS / Linux** |
| Linux | Your terminal app | **macOS / Linux** |

> **On Windows, know which one you have.** A prompt starting with `PS C:\>` is
> PowerShell. A prompt that is just `C:\>` is Command Prompt. They need different commands.
>
> **In PowerShell, type `pteri.cmd`, `npm.cmd` and `npx.cmd`** instead of `pteri`,
> `npm` and `npx`. This avoids the "running scripts is disabled on this system" error.

---

## 1. Install

You need **Node.js 20 or newer** (22 or 24 recommended), from [nodejs.org](https://nodejs.org).
Check with `node --version`.

**macOS / Linux / Command Prompt**

```sh
npm install -g @pteri/cli
pteri help
```

**PowerShell**

```powershell
npm.cmd install -g "@pteri/cli"
pteri.cmd help
```

You should see a list of commands starting with `usage:`.

**Without installing:** put `npx @pteri/cli` (PowerShell: `npx.cmd "@pteri/cli"`)
wherever this page says `pteri`, for example `npx @pteri/cli help`.

**Update:** `npm install -g @pteri/cli@latest`
**Remove:** `npm uninstall -g @pteri/cli`

---

## 2. Five-minute tutorial

This uses a **public test phrase**, so your output should match this page exactly.

> ⚠️ Everyone knows this phrase. Never use it for anything real.

### Step 1: give the terminal the seed phrase

`pteri` reads the seed phrase from an environment variable called `PTERI_MNEMONIC`.

**macOS / Linux**

```bash
export PTERI_MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
```

**PowerShell**

```powershell
$env:PTERI_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
```

**Command Prompt** (no quotes)

```bat
set PTERI_MNEMONIC=abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
```

This lasts until you close that terminal window. A new window needs it again.

### Step 2: see your address

```sh
pteri restore
```

(PowerShell: `pteri.cmd restore`. The same applies to every command below.)

```text
path:       m/44'/7337'/0'/0'/0'
address:    ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9
publicKey:  6a8a1a8fbf5f9186a336e1bc6b3748c495af17b612dce394880463df3a34eb2f
```

The **address** is your public identity. It is safe to share.

### Step 3: sign something

```sh
pteri sign "I approve invoice #42"
```

```text
address:   ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9
signature: aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y8t2DnOsDLaj8uEohKwfmGry4GRpeCZPmcpDK9OcwUluJCvqetPYY2d_jqS8IMR2-yP0RqnnR4TtlcZVuZM3bAI
```

### Step 4: verify it

To check a signature, someone needs three things from you: the address, the exact
message and the signature. They do not need your seed phrase.

```sh
pteri verify ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9 "I approve invoice #42" aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y8t2DnOsDLaj8uEohKwfmGry4GRpeCZPmcpDK9OcwUluJCvqetPYY2d_jqS8IMR2-yP0RqnnR4TtlcZVuZM3bAI
```

```text
VALID
```

Change `#42` to `#43` and run it again. It prints `INVALID`.

### Step 5: clear the test phrase

| Shell | Command |
|---|---|
| macOS / Linux | `unset PTERI_MNEMONIC` |
| PowerShell | `Remove-Item Env:PTERI_MNEMONIC` |
| Command Prompt | `set PTERI_MNEMONIC=` |

---

## 3. Use your own wallet

### Create it

```sh
pteri new
```

```text
seed phrase: (24 words)
             ^ write this down offline. Anyone with it owns the wallet.
path:        m/44'/7337'/0'/0'/0'
address:     pt…
publicKey:   …
```

> **The wallet is not saved anywhere.** These words are the wallet. Write them on
> paper before you close the window: if you lose them, nobody can recover it.

`pteri new 12` gives 12 words instead of 24.

### Load it without leaving it in your history

Terminals save the commands you type, so do not type a real phrase directly into
an `export`, `set` or `$env:` line. Let the terminal ask for it instead.

**macOS / Linux** (nothing appears while you type or paste; press Enter when done)

```bash
printf 'Seed phrase: '; read -rs PTERI_MNEMONIC; echo; export PTERI_MNEMONIC
```

**PowerShell** (the words are visible on screen)

```powershell
$env:PTERI_MNEMONIC = Read-Host "Seed phrase"
```

**Command Prompt** (the words are visible on screen)

```bat
set /p PTERI_MNEMONIC=Seed phrase: 
```

Run `pteri restore` and check that the address is the one you wrote down. Clear the
phrase when you finish ([Step 5](#step-5-clear-the-test-phrase)).

### Optional: a passphrase

`PTERI_PASSPHRASE` adds an extra secret (a "25th word"). Set it the same way,
**before** `pteri new` and every time you use the wallet.

A wrong passphrase gives **no error**, just a different address. A forgotten one
cannot be recovered.

### Optional: several addresses from one phrase

Each index (0, 1, 2…) is a separate address. The default is 0.

```sh
pteri restore 1
pteri sign "hello" 1
pteri envelope "hello" --index 1
```

> `restore` and `sign` take the index as a plain number. Only `envelope` uses
> `--index`. `pteri sign "hello" --index 1` ignores the flag and signs with index 0.

---

## 4. Envelopes: signatures that expire

A normal signature is valid forever, so anyone who sees it can present it again. For
actions such as "deploy" or "pay", use an **envelope**. It expires after at most 5
minutes and can name the service it is meant for.

Load a wallet first ([step 1](#step-1-give-the-terminal-the-seed-phrase)). The second
command must run before the envelope expires.

**macOS / Linux**

```bash
pteri envelope '{"action":"deploy"}' --ttl 60 --aud ci.example.com > signed.json
pteri verify-envelope - --aud ci.example.com < signed.json
```

**PowerShell** (put `\` before each inner `"`, and use `pteri.cmd`)

```powershell
pteri.cmd envelope '{\"action\":\"deploy\"}' --ttl 60 --aud ci.example.com > signed.json
Get-Content signed.json -Raw | pteri.cmd verify-envelope - --aud ci.example.com
```

**Command Prompt**

```bat
pteri envelope "{\"action\":\"deploy\"}" --ttl 60 --aud ci.example.com > signed.json
pteri verify-envelope - --aud ci.example.com < signed.json
```

Result:

```text
VALID
signer:    ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9
expiresAt: 2026-12-22T13:27:53.095Z
payload:   {"action":"deploy"}
```

Check that `payload` still has its quotes. `{action:deploy}` means the shell removed
them; use the exact form for your shell above.

- `-` means "read the envelope from the input". A file name such as
  `pteri verify-envelope signed.json` does not work.
- The payload can be plain text, so `pteri envelope "deploy billing"` avoids quoting problems.
- **Always pass `--aud` when verifying** if the envelope has an audience. Without it, any audience is accepted.
- Add `--address pt…` to require a particular signer. Without it, a valid envelope from *anyone* passes.
- Verification allows 30 seconds of clock difference, so a 60-second envelope is accepted for up to about 90 seconds.
- The CLI has no memory, so it accepts the same envelope repeatedly until it expires. To
  accept each one only once, verify with a nonce store in [`@pteri/sdk`](https://www.npmjs.com/package/@pteri/sdk).

---

## Command reference

| Command | What it does | Needs seed phrase |
|---|---|---|
| `pteri new [12\|24]` | Create a wallet and print it. Default 24 words; any value other than `12` also gives 24. | No |
| `pteri restore [index]` | Show path, address and public key | Yes |
| `pteri sign "<message>" [index]` | Print address and signature | Yes |
| `pteri sign-key <privateKeyHex> "<message>"` | Sign with a raw 64-character hex key; prints only the signature | No |
| `pteri verify <address> "<message>" <signature>` | Print `VALID` or `INVALID` | No |
| `pteri envelope "<payload>" [options]` | Print a signed envelope as JSON | Yes |
| `pteri verify-envelope <json \| -> [options]` | Print `VALID` with details, or `INVALID: <reason>` | No |
| `pteri help` | List the commands | No |

> `sign-key` puts the private key in your shell history. Use it only with test keys.

**Options for `envelope`**

| Option | Default | Meaning |
|---|---|---|
| `--ttl <seconds>` | `60` | Lifetime, 1 to 300 |
| `--aud <name>` | none | Service the envelope is for |
| `--index <n>` | `0` | Which address signs |

**Options for `verify-envelope`**

| Option | Meaning |
|---|---|
| `--aud <name>` | Require this exact audience |
| `--address <pt…>` | Require this signer |

Write options as `--ttl 60`, not `--ttl=60`. Unknown options are ignored without a
warning, so check the spelling. A message cannot start with `--`.

**Environment variables**

| Variable | Used by | Meaning |
|---|---|---|
| `PTERI_MNEMONIC` | `restore`, `sign`, `envelope` | Seed phrase |
| `PTERI_PASSPHRASE` | `new`, `restore`, `sign`, `envelope` | Optional passphrase |

`pteri` does not read `.env` files.

**Exit codes:** `0` means success or `VALID`. `1` means `INVALID` or any error.
Results go to stdout and errors to stderr.

**Why an envelope is `INVALID`**

| Reason | Meaning |
|---|---|
| `EXPIRED` | Too old. Create a new one. |
| `NOT_YET_VALID` | Created in the future: one computer's clock is wrong |
| `AUDIENCE_MISMATCH` | `--aud` differs from the envelope's audience |
| `ADDRESS_MISMATCH` | Signed by a different address than `--address` |
| `BAD_SIGNATURE` | Something was changed after signing |
| `MALFORMED` | Not a complete signed envelope, or not JSON |
| `TTL_TOO_LONG` | Lifetime is over 300 seconds |
| `UNSUPPORTED_VERSION` | Made with a different envelope version |

---

## Scripts and CI

**bash**

```bash
if pteri verify "$ADDRESS" "$MESSAGE" "$SIGNATURE"; then echo "ok"; else echo "rejected"; fi

# Keep only the signature
SIG=$(pteri sign "release 1.2.0" | awk '/^signature:/ {print $2}')
```

**PowerShell**

```powershell
pteri.cmd verify $address $message $signature
if ($LASTEXITCODE -eq 0) { "ok" } else { "rejected" }

# Keep only the signature
$sig = (pteri.cmd sign "release 1.2.0" | Select-String '^signature:\s+(\S+)').Matches[0].Groups[1].Value
```

**GitHub Actions** (store the phrase as a repository secret)

```yaml
- uses: actions/setup-node@v4
  with:
    node-version: 22
- run: npx --yes @pteri/cli sign "release ${GITHUB_SHA}"
  env:
    PTERI_MNEMONIC: ${{ secrets.PTERI_MNEMONIC }}
```

Use a separate wallet for CI, not your personal one.

---

## Troubleshooting

**`pteri.ps1 cannot be loaded because running scripts is disabled on this system`**
Use `pteri.cmd` instead of `pteri` in PowerShell (likewise `npm.cmd` and `npx.cmd`).

**`'pteri' is not recognized` / `command not found: pteri`**
Close and reopen the terminal after installing. If it still fails, use `npx @pteri/cli help`,
or run `npm config get prefix` and add that folder to your PATH (on macOS and Linux, its `bin` subfolder).

**`EACCES: permission denied` during install (macOS / Linux)**
Use `npx @pteri/cli` with no install, or install Node with [nvm](https://github.com/nvm-sh/nvm). Avoid `sudo npm install`.

**`Set PTERI_MNEMONIC (and optionally PTERI_PASSPHRASE) first.`**
The variable is not set in *this* window. Repeat [step 1](#step-1-give-the-terminal-the-seed-phrase).
On Windows, check that you used the command for your shell: `set` does not work in
PowerShell, `$env:` does not work in Command Prompt, and `export` works in neither.

**`Invalid BIP39 mnemonic (bad word or checksum)`**
A word is misspelled, missing or in the wrong order. In Command Prompt, also check that you did not put quotes around the phrase.

**`verify` says `INVALID` but it looks right**
The message must match exactly, including spaces, capitals and punctuation. Shells can
also change text: `$` inside double quotes in bash and PowerShell, `!` in bash, `%` in
Command Prompt. Use single quotes in bash and PowerShell: `pteri sign 'pay $50'`.

**`INVALID: MALFORMED (not JSON)`**
You passed a file name instead of `-`, or the file is not plain JSON. Copy the command for your shell from [Envelopes](#4-envelopes-signatures-that-expire).

**`The '<' operator is reserved for future use`**
PowerShell does not support `<`. Use the `Get-Content … |` form.

**Another program cannot read `signed.json` made in PowerShell**
Windows PowerShell 5.1 writes `>` files as UTF-16. Use `… | Out-File signed.json -Encoding ascii` for plain-English payloads.

**`missing value for --help`**
Help is only available as `pteri help`, not after a command.

**`needs WebCrypto`**
Node is too old. Install version 20 or newer.

**The address is not the one I expected**
Check the index and `PTERI_PASSPHRASE`. Pteri addresses also never match Bitcoin or Litecoin addresses made from the same phrase.

---

## Security

- Anyone with your seed phrase can sign as you. Never paste it into a chat, website or issue.
- Other programs running under your account may be able to read environment variables. Clear the phrase when you finish.
- This software has not had an independent security audit.

## License

Apache-2.0
