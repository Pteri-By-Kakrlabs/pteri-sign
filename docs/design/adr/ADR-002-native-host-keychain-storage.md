# ADR-002: Native Host OS Keychain Storage for Seed Credentials

## Status
Accepted

## Context
Autonomous AI agents running in developer environments often ingest credentials through plaintext `.env` files or command-line parameters. This practice exposes cryptographic keys to accidental git commits, process tree inspections, and unencrypted transcript logs. Pteri must eliminate plaintext seed phrase exposure and guarantee zero secret leakage ([FR-04], [NFR-03]).

## Considered Options
1. **Option 1: Plaintext Configuration Files or `.env` Variables**
   - *Pros:* Simple to implement and configure.
   - *Cons:* High risk of accidental secret leakage into git repositories, shell history, and agent debug transcripts.
2. **Option 2: Encrypted Local Files with Master Passphrase**
   - *Pros:* Portable across operating systems.
   - *Cons:* Requires prompt-based password entry on every execution, disrupting autonomous, headless agent workflows.
3. **Option 3: Native Host OS Credential Managers (wincred, Keychain, Secret Service)**
   - *Pros:* Hardware-backed credential protection, native OS access controls, zero plaintext files on disk, and fail-fast prevention of environment variable leakage.
   - *Cons:* Requires platform-specific abstraction logic across Windows, macOS, and Linux.

## Decision
Adopt **Option 3: Native Host OS Credential Managers**. The application interfaces with:
- **Windows:** Windows Credential Manager (`wincred`)
- **macOS:** Apple Keychain Services (`security`)
- **Linux:** Freedesktop Secret Service API (`libsecret`)

Additionally, `pteri-mcp` enforce a fail-fast boot check: if `PTERI_MNEMONIC` is found in `process.env`, the process immediately aborts with exit code 1 to prohibit insecure deployment patterns.

## Consequences
- **Positive:**
  - Zero plaintext secrets stored on disk or in shell environment variables.
  - Complies strictly with NFR-03 (Zero Secret Leakage).
- **Negative:**
  - Headless Linux CI containers without a DBus daemon require mock or configured secret service wrappers.
