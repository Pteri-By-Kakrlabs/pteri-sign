# Pteri Design Document (v1)

> **System Architecture & Technical Design** · Pteri: Cryptographic Agent Identity & Attestation · Version 1 · November 2026

---

## 1. Overview

### 1.1 Product Description
Pteri is a zero-dependency, local-first cryptographic attestation tool and Model Context Protocol (MCP) server engineered for autonomous AI agents and backend verification systems. It provides deterministic Ed25519 digital message signing and stateless signature verification with zero cloud operating infrastructure costs ($0.00/mo), eliminating per-signature SaaS surcharges and cloud key exposure.

Pteri operates strictly under **NIST SP 800-63B Single-Factor Cryptographic Attestation** standards (proof-of-possession of a private signing key) and deliberately avoids multi-factor or biometric claims.

### 1.2 System Goals
- **Zero-Cloud Operating Footprint:** Execute all cryptographic derivation, signing, and verification on local developer hardware using Node.js built-ins (`node:crypto`) without cloud databases, key vaults, or external network dependencies ([FR-01], [FR-02], [NFR-02], [NFR-05]).
- **Sub-50ms Stateless Verification:** Verify Ed25519 signatures and replay envelopes via in-memory execution (<10ms local p99, <50ms HTTP p99) without disk I/O or stateful database storage ([FR-02], [NFR-01], [NFR-02]).
- **Cryptographic Replay Defense:** Enforce mandatory structured envelopes containing unique nonces, generation timestamps, and maximum time-to-live boundaries (TTL <= 300s) ([FR-03]).
- **Host Keychain Protection:** Ingest seed phrases exclusively through native OS credential managers (Windows Credential Manager, macOS Keychain, Linux Secret Service), rejecting plaintext environment variables and shell history leaks ([FR-04], [NFR-03]).
- **Deterministic Agent Boundaries:** Constrain autonomous agent MCP signing actions through regex-based target pattern allowlists to prevent prompt-injection attacks from signing arbitrary payloads ([FR-05]).
- **Dual Binary Distribution:** Ship standalone, executable CLI (`pteri`) and MCP server (`pteri-mcp`) entry points under the Apache-2.0 commercial open-core license accompanied by developer terms under 1,200 words ([FR-06], [FR-07], [FR-08]).

### 1.3 Architectural Constraints
- **Nomenclature Rule ([NFR-04]):** Zero occurrences of `MFA` or `Multi-Factor` in any source code, documentation, APIs, or metadata.
- **Zero Disk Persistence ([FR-02], [NFR-02]):** Verification services must perform exactly 0 database writes, 0 temporary file writes, and 0 outbound network requests.
- **Derivation Path Lock ([FR-01]):** Permanently freeze SLIP-0044 coin type constant `PTERI_COIN_TYPE = 7337` (`m/44'/7337'/0'/0'/0'` (all hardened, as SLIP-0010 Ed25519 requires)).
- **Credential Hygiene ([FR-04], [NFR-03]):** The MCP server process must fail-fast with exit code 1 if `PTERI_MNEMONIC` is detected in process environment variables.

---

## 2. Architecture

The Pteri system is organized into three primary operational boundaries:
1. **Local Developer Workstation (Execution & Signing Boundary):** Houses the CLI and the MCP Stdio Server, interfacing directly with native OS credential stores.
2. **AI Agent Host / Client (Tool Orchestration Boundary):** Desktop agent environments (Cursor, Claude Desktop, AutoGen, LangChain) executing tools over `stdio` JSON-RPC.
3. **Verification Boundary (Stateless REST / Embedded Library):** Backend microservices and API gateways validating agent attestations.

```mermaid
flowchart TB
    subgraph OS_Keystore ["Native Host OS Keystore"]
        direction TB
        WIN["Windows Credential Manager (wincred)"]
        MAC["macOS Keychain (security)"]
        LNX["Linux Secret Service API (libsecret)"]
    end

    subgraph Local_Workstation ["Local Developer Machine"]
        CLI["Pteri CLI Tool (bin/pteri)"]
        MCP["Pteri MCP Stdio Server (bin/pteri-mcp)"]
        KEY_RESOLVER["OS Keychain Resolver Module"]
        POL_ENG["Policy Engine (Regex Allowlists)"]
        CRYPTO_CORE["Pteri Crypto Core (node:crypto Ed25519)"]
        
        CLI -->|"store / read credentials"| KEY_RESOLVER
        MCP -->|"read credentials (fail on env)"| KEY_RESOLVER
        KEY_RESOLVER --> WIN
        KEY_RESOLVER --> MAC
        KEY_RESOLVER --> LNX
        
        MCP --> POL_ENG
        POL_ENG -->|"authorized action"| CRYPTO_CORE
        CLI --> CRYPTO_CORE
    end

    subgraph Agent_Host ["Autonomous AI Agent Environment"]
        AGENT["AI Agent / MCP Client (Claude Desktop / Cursor)"]
        AGENT <-->|"JSON-RPC 2.0 over stdio"| MCP
    end

    subgraph Verification_Tier ["Backend Verification Tier (Zero-State)"]
        direction TB
        HTTP_SVC["Stateless Verification API (POST /signature/verify)"]
        LIB_VERIFY["In-Process Crypto Verifier"]
        ENV_CHECK["Replay Envelope Validator (nonce, timestamp, TTL <= 300s)"]
        ED_VERIFY["Ed25519 Stateless Math Engine"]
        
        HTTP_SVC --> ENV_CHECK
        LIB_VERIFY --> ENV_CHECK
        ENV_CHECK -->|"valid envelope"| ED_VERIFY
    end

    AGENT -->|"transmit signed attestation envelope"| HTTP_SVC
    CLI -->|"local verification test"| LIB_VERIFY
```

---

## 3. Components

| Component | Responsibility | Mapped Requirements |
|---|---|---|
| **Pteri Crypto Core** (`packages/sdk`, `@pteri/sdk`) | Implements pure cryptographic routines on WebCrypto (zero dependencies): BIP39 mnemonic entropy generation/validation, SLIP-0010 Ed25519 key derivation with permanently frozen `PTERI_COIN_TYPE = 7337`, address derivation (`pt` prefix + 40 hex chars), and deterministic Ed25519 message signing & stateless verification. | [FR-01], [FR-02], [NFR-01], [NFR-03] |
| **Keychain Resolver Module** (`src/security/keychain.service.ts`) | Interfaces directly with Windows Credential Manager, macOS Keychain, and Linux Secret Service. Ingests secrets safely into memory, prevents disk writes, and enforces fail-fast process termination if `PTERI_MNEMONIC` is passed in environment variables. | [FR-04], [NFR-03] |
| **MCP Stdio Server** (`src/mcp/pteri-mcp.ts`, `src/mcp/main.ts`) | Provides a zero-dependency JSON-RPC 2.0 server over `stdio` compatible with Claude Desktop and Cursor. Exposes tools `verify_message`, `inspect_signature`, `get_my_address`, and `sign_message`. Ensures private keys never enter `stdout` or logs. | [FR-04], [FR-05], [FR-06], [NFR-03], [NFR-05] |
| **Regex Policy Engine** (`src/mcp/policy-engine.ts`) | Evaluates outbound agent action payloads against structured regular expression allowlists (`allowedPatterns`) before invoking signing routines. Rejects unmatched or prompt-injected requests with code `ACTION_DISALLOWED`. | [FR-05], [NFR-03] |
| **Envelope & Replay Validator** (`src/signature/envelope.validator.ts`, `src/signature/signature.dto.ts`) | Validates incoming signing payloads: enforces presence of `nonce`, `timestamp`, and `expiresAt`, validates that TTL (`expiresAt - timestamp`) is <= 300 seconds, and verifies current clock time has not passed `expiresAt`. | [FR-03], [NFR-01], [NFR-02] |
| **Stateless Verification Service & Controller** (`src/signature/signature.service.ts`, `signature.controller.ts`) | Exposes `POST /signature/verify` and `GET /docs` via NestJS. Runs verification in <20ms without database lookups, socket openings, or file system modifications. | [FR-02], [FR-03], [NFR-01], [NFR-02], [NFR-04] |
| **Pteri CLI Application** (`scripts/pteri.ts`, `bin/pteri`) | Developer-facing command-line tool providing commands `new`, `restore`, `sign`, and `verify`. Interacts with host keychains and outputs clean formatting with zero secret leakage. | [FR-04], [FR-06], [NFR-03], [NFR-05] |
| **Distribution & Licensing Package** (`package.json`, `LICENSE`, `TERMS.md`) | Configures executable `bin` bindings for `pteri` and `pteri-mcp`, standard Apache-2.0 licensing, and concise plain-English developer terms (<1,200 words, Flesch score >= 60) disclaiming agent prompt-injection liability. | [FR-06], [FR-07], [FR-08], [NFR-04] |

---

## 4. Data Model

Pteri is completely stateless at runtime, maintaining zero persistent relational or NoSQL database tables. The data model specifies in-memory schemas, binary encodings, envelope structures, and configuration files.

```mermaid
erDiagram
    IDENTITY_WALLET {
        string mnemonic "BIP39 12 or 24 words (in OS Keychain)"
        string passphrase "BIP39 optional 25th word"
        string derivationPath "m/44'/7337'/0'/0/index"
        string privateKeyHex "32 bytes raw Ed25519 private seed"
        string publicKeyHex "32 bytes raw Ed25519 public key"
        string address "pt + 40 hex characters"
    }

    REPLAY_ENVELOPE {
        string message "Original plaintext action payload"
        string nonce "Unique UUIDv4 or 32-byte hex string"
        int64 timestamp "Unix epoch timestamp in seconds"
        int64 expiresAt "Unix epoch expiration timestamp"
    }

    SIGNED_ATTESTATION {
        string envelopeJson "Serialized canonical REPLAY_ENVELOPE"
        string signature "Base64URL(publicKey || rawSignature)"
        string signerAddress "pt + 40 hex derived address"
    }

    POLICY_CONFIG {
        string version "Policy schema version"
        string accountIndex "Key index for signing"
        stringList allowedPatterns "Array of ECMA-262 regex strings"
    }

    IDENTITY_WALLET ||--o{ SIGNED_ATTESTATION : signs
    POLICY_CONFIG ||--o{ SIGNED_ATTESTATION : permits
    REPLAY_ENVELOPE ||--|| SIGNED_ATTESTATION : wrapped_in
```

### 4.1 Entities & Schemas

#### 1. Identity Wallet & Key Hierarchy
- **Derivation Path:** Strictly `m/44'/7337'/0'/0/index` where `7337` is the locked SLIP-0044 coin type constant `PTERI_COIN_TYPE`.
- **Address Rule:** `pt` prefix followed by the first 20 bytes (40 hex characters) of `sha256(publicKey)`.
- **Signature Format:** Base64URL-encoded 96-byte composite binary block:
  `[ 32 bytes raw Ed25519 public key ] || [ 64 bytes Ed25519 signature ]`.
  This guarantees that verifiers can unpack the public key statelessly without needing a remote public-key registry or stateful key lookup.

#### 2. Replay Protection Envelope (`ReplayEnvelopeDto`)
```json
{
  "message": "agent:action:read",
  "nonce": "550e8400-e29b-41d4-a716-446655440000",
  "timestamp": 1795737600,
  "expiresAt": 1795737800
}
```
- `message` (*string, required*): The substantive action or claim text.
- `nonce` (*string, required*): High-entropy unique string (UUIDv4 or >=16-byte hex).
- `timestamp` (*integer, required*): Creation time as Unix epoch seconds.
- `expiresAt` (*integer, required*): Expiration time as Unix epoch seconds.
- **Validation Rules:**
  1. `expiresAt >= timestamp`.
  2. `(expiresAt - timestamp) <= 300` (TTL cannot exceed 5 minutes / 300 seconds).
  3. `expiresAt >= current_system_time` (Rejects expired tokens).

#### 3. Verification Request Payload (`VerifySignatureDto`)
```json
{
  "address": "pt7f8a92b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9",
  "message": "{\"message\":\"agent:action:read\",\"nonce\":\"550e8400-e29b-41d4-a716-446655440000\",\"timestamp\":1795737600,\"expiresAt\":1795737800}",
  "signature": "8vA4...Base64URL...96bytes"
}
```
- Alternatively accepts unpackaged envelope properties alongside `signature` and `address`.

#### 4. Policy Configuration File (`pteri-policy.json`)
Stored optionally in the developer workspace or user home directory (`~/.pteri/policy.json`):
```json
{
  "version": "1.0.0",
  "accountIndex": 0,
  "allowedPatterns": [
    "^agent:action:(read|list)$",
    "^transfer:0x[a-fA-F0-9]{40}:limit:50$",
    "^attest:job:[a-zA-Z0-9_-]+:status:(success|failed)$"
  ]
}
```
- Evaluated using strict anchored regex matching before invoking the local signing key.

---

## 5. Interfaces

### 5.1 Model Context Protocol (MCP) `stdio` JSON-RPC Interface

Communication occurs strictly over `stdin`/`stdout` using JSON-RPC 2.0. Logging and operational diagnostics are piped exclusively to `stderr`.

#### Tool 1: `verify_message`
- **Description:** Verifies an Ed25519 signature and validates replay envelope constraints.
- **Input Schema:**
  ```json
  {
    "type": "object",
    "properties": {
      "address": { "type": "string", "pattern": "^pt[0-9a-fA-F]{40}$" },
      "message": { "type": "string" },
      "signature": { "type": "string" }
    },
    "required": ["address", "message", "signature"]
  }
  ```
- **Output (`result`):**
  ```json
  {
    "valid": true,
    "address": "pt7f8a92b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9",
    "envelope": {
      "nonce": "550e8400-e29b-41d4-a716-446655440000",
      "ttlRemaining": 142
    }
  }
  ```
- **Errors:** Returns `{ valid: false, reason: "EXPIRED" | "EXPIRED_TTL" | "INVALID_SIGNATURE" | "ADDRESS_MISMATCH" }`.

#### Tool 2: `inspect_signature`
- **Description:** Unpacks the 96-byte composite signature without performing cryptographic verification.
- **Input Schema:** `{ "signature": "<Base64URL>" }`.
- **Output (`result`):** `{ "publicKey": "<32-byte-hex>", "derivedAddress": "pt...", "signaturePart": "<64-byte-hex>" }`.

#### Tool 3: `get_my_address`
- **Description:** Returns the active public address for the agent's OS-keychain-backed identity.
- **Input Schema:** `{ "accountIndex": 0 }` (optional).
- **Output (`result`):** `{ "address": "pt...", "publicKey": "<32-byte-hex>", "path": "m/44'/7337'/0'/0/0" }`.

#### Tool 4: `sign_message`
- **Description:** Validates the message against regex policy allowlists and signs it.
- **Input Schema:** `{ "message": "<string>" }` or structured `{ "payload": "<string>", "ttl": 300 }`.
- **Output (`result`):** `{ "signature": "<Base64URL>", "envelope": { ... }, "address": "pt..." }`.
- **Errors:**
  - `-32001 ACTION_DISALLOWED`: Message fails all regex patterns in `allowedPatterns`.
  - `-32002 KEYCHAIN_UNAVAILABLE`: OS credential store could not be unlocked.
  - `-32003 SIGNING_DISABLED`: `PTERI_MCP_ALLOW_SIGNING` is not enabled.

### 5.2 Stateless HTTP REST API (NestJS)

#### `POST /signature/verify`
- **Request Headers:** `Content-Type: application/json`
- **Request Body:**
  ```json
  {
    "address": "pt7f8a92b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9",
    "message": "{\"message\":\"agent:action:read\",\"nonce\":\"550e...\",\"timestamp\":1795737600,\"expiresAt\":1795737800}",
    "signature": "8vA4_..._96bytes"
  }
  ```
- **Responses:**
  - `200 OK`: `{ "valid": true }`
  - `400 Bad Request`: `{ "valid": false, "statusCode": 400, "message": "Replay envelope missing nonce, timestamp, or expiresAt", "error": "Bad Request" }`
  - `422 Unprocessable Entity`: `{ "valid": false, "reason": "EXPIRED_TTL", "message": "Envelope TTL exceeds maximum allowable window of 300 seconds" }`
  - `200 OK (Cryptographically Invalid)`: `{ "valid": false, "reason": "INVALID_SIGNATURE" }`

#### `GET /docs`
- Serves Swagger/OpenAPI documentation formatted strictly using "Cryptographic Agent Identity & Attestation" nomenclature.

### 5.3 CLI Interface (`pteri`)

- `pteri new [12|24]`: Generates a fresh mnemonic seed and securely stores it in the host OS Keychain under service identifier `pteri-sign`.
- `pteri restore [index]`: Prompts for a 12- or 24-word seed phrase via masked terminal input and saves it to OS Keychain.
- `pteri sign "<message>" [index]`: Loads secret from Keychain and prints formatted signed envelope.
- `pteri verify <address> "<message>" <signature>`: Runs immediate stateless verification locally.

---

## 6. Key Flows

### 6.1 Flow FR-01: Permanent Key Derivation Path & Address Generation

```mermaid
sequenceDiagram
    autonumber
    participant Dev as "Developer / Agent"
    participant CLI as "Pteri CLI / Engine"
    participant Crypto as "Pteri Crypto Core"
    participant OSKey as "OS Keychain"

    Dev->>CLI: pteri new 24
    CLI->>Crypto: generateMnemonic(24)
    Crypto-->>CLI: 24-word BIP39 mnemonic
    CLI->>Crypto: walletFromMnemonic(mnemonic, "", 0, 0)
    Note over Crypto: Derives seed via PBKDF2<br/>Applies SLIP-0010 Ed25519<br/>Path: m/44'/7337'/0'/0/0
    Crypto-->>CLI: Wallet(address: pt..., pubKey, privKey)
    CLI->>OSKey: setPassword("pteri-sign", "default", mnemonic)
    OSKey-->>CLI: Success
    CLI-->>Dev: Print Address (pt...) and PubKey
    Note over CLI: Mnemonic cleared from memory<br/>0 plaintext seeds logged
```

### 6.2 Flow FR-02 & FR-03: Stateless Verification with Replay Protection Envelope

```mermaid
sequenceDiagram
    autonumber
    participant Verifier as "Backend Verifier / API Gateway"
    participant HTTP as "POST /signature/verify"
    participant EnvVal as "Envelope Validator"
    participant Crypto as "Pteri Crypto Core"

    Verifier->>HTTP: POST { address, message (JSON envelope), signature }
    HTTP->>EnvVal: validateEnvelope(messageJson)
    
    alt Missing nonce, timestamp, or expiresAt
        EnvVal-->>HTTP: Error: Missing envelope fields
        HTTP-->>Verifier: 400 Bad Request
    else TTL (expiresAt - timestamp) > 300s
        EnvVal-->>HTTP: Error: EXPIRED_TTL
        HTTP-->>Verifier: 422 Unprocessable { valid: false, reason: "EXPIRED_TTL" }
    else expiresAt < currentEpoch
        EnvVal-->>HTTP: Error: EXPIRED
        HTTP-->>Verifier: 200 OK { valid: false, reason: "EXPIRED" }
    else Envelope Valid
        EnvVal-->>HTTP: Envelope OK
        HTTP->>Crypto: verifyMessage(address, message, signature)
        Note over Crypto: Extract 32-byte PubKey from signature<br/>Verify pt address == sha256(PubKey)[0:20]<br/>Verify Ed25519 signature over prefixed message
        alt Cryptographic Verification Matches
            Crypto-->>HTTP: true
            HTTP-->>Verifier: 200 OK { valid: true }
        else Signature Invalid
            Crypto-->>HTTP: false
            HTTP-->>Verifier: 200 OK { valid: false, reason: "INVALID_SIGNATURE" }
        end
    end
```

### 6.3 Flow FR-04: OS Keychain Secret Retrieval & Environment Sanitization

```mermaid
sequenceDiagram
    autonumber
    participant Host as "Agent Host Runtime"
    participant Main as "MCP main.ts Bootstrapper"
    participant Resolver as "Keychain Resolver"
    participant OS as "OS Keychain (Win/Mac/Linux)"

    Host->>Main: Exec pteri-mcp (stdio)
    Main->>Main: Check process.env.PTERI_MNEMONIC
    
    alt PTERI_MNEMONIC is present in process.env
        Note over Main: Security Violation detected!<br/>Cleartext env vars forbidden
        Main->>Main: console.error("Insecure PTERI_MNEMONIC env var detected!")
        Main-->>Host: process.exit(1)
    else Environment Clean
        Main->>Resolver: getMnemonicSecret("pteri-sign")
        Resolver->>OS: Query credential for "pteri-sign"
        OS-->>Resolver: Mnemonic string (in-memory)
        Resolver-->>Main: Mnemonic string
        Main->>Main: Initialize McpServer instance in memory
        Note over Main: No disk temporary files written<br/>Ready for JSON-RPC stdio
    end
```

### 6.4 Flow FR-05: MCP Scoped Action Regex Policy Enforcement

```mermaid
sequenceDiagram
    autonumber
    participant Agent as "AI Agent (Claude / Cursor)"
    participant MCP as "MCP Server (pteri-mcp)"
    participant Policy as "Regex Policy Engine"
    participant Crypto as "Crypto Core"

    Agent->>MCP: JSON-RPC call: sign_message { message: "agent:action:delete_all" }
    MCP->>Policy: checkAllowed("agent:action:delete_all")
    Note over Policy: Evaluates against allowedPatterns:<br/>["^agent:action:(read|list)$", ...]
    
    alt Message does not match any regex
        Policy-->>MCP: Disallowed (Match Failed)
        MCP-->>Agent: JSON-RPC Error -32001: ACTION_DISALLOWED
    else Message matches allowed pattern
        Policy-->>MCP: Allowed
        MCP->>Crypto: createEnvelope + signMessage(privKey, envelope)
        Crypto-->>MCP: Base64URL 96-byte signature
        MCP-->>Agent: JSON-RPC Result { signature, envelope, address }
    end
```

### 6.5 Flow FR-06, FR-07 & FR-08: Local Binary Packaging, Licensing & Terms

```mermaid
sequenceDiagram
    autonumber
    participant Builder as "Developer / Build System"
    participant Pkg as "package.json"
    participant TSC as "TypeScript Compiler / Nest CLI"
    participant License as "LICENSE & TERMS.md"

    Builder->>TSC: npm run build
    TSC->>TSC: Compile src/**/*.ts & scripts/pteri.ts to dist/
    TSC->>TSC: Preserve shebang #!/usr/bin/env node on bin files
    Builder->>Pkg: Verify bin mappings ("pteri": "dist/scripts/pteri.js", "pteri-mcp": "dist/src/mcp/main.js")
    Builder->>Pkg: Verify license == "Apache-2.0"
    Builder->>License: Verify LICENSE (Apache-2.0) and TERMS.md (<1200 words, Flesch >= 60)
    Note over Builder: Package ready for global npm link or local binary execution
```

---

## 7. User Interface & Automation Control IDs

While Pteri Phase 1 operates predominantly via CLI and headless MCP servers, interactive developer tools and verification inspectors are critical for testing, auditing, and human-in-the-loop oversight.

### 7.1 Key Screens

| Screen | Purpose | User Stories | Requirements | Mockup Link |
|---|---|---|---|---|
| **Interactive Signing Approval Modal** | Desktop modal prompt for human operator confirmation of sensitive agent signing requests. | US-07 | [FR-09] | [mockups/signing-modal.html](mockups/signing-modal.html) |
| **Stateless Verifier Portal & Inspector** | Browser-based interactive tool for verifying Ed25519 signatures, inspecting envelopes, and testing replay defense. | US-02, US-03 | [FR-02], [FR-03], [NFR-01], [NFR-04] | [mockups/verifier-portal.html](mockups/verifier-portal.html) |
| **Identity & Policy Management Console** | Local dashboard to view derived public key/address, verify OS keychain status, and test regex action allowlists. | US-01, US-04, US-05 | [FR-01], [FR-04], [FR-05], [NFR-03] | [mockups/key-management.html](mockups/key-management.html) |

### 7.2 Navigation Architecture

```mermaid
flowchart TD
    ROOT["Pteri Local Developer Interface"]
    DASH["Identity & Policy Console (key-management.html)"]
    VERIF["Stateless Verifier Portal (verifier-portal.html)"]
    MODAL["Interactive Signing Modal (signing-modal.html)"]
    
    ROOT --> DASH
    ROOT --> VERIF
    DASH -->|"Test Action Payload"| MODAL
    MODAL -->|"After Decision"| DASH
    VERIF -->|"Inspect Derived Key"| DASH
```

### 7.3 Screen States & Automation Control Specifications

#### Screen 1: Interactive Signing Approval Modal (`signing-modal.html`)
- **Empty State:** Displayed when invoked without active payload; prompts "Waiting for incoming agent signing request...".
- **Loading State:** Spinner with label "Deriving signature from secure OS keychain...".
- **Error State:** Red alert banner "Action Disallowed: Target payload failed configured regex policy" or "OS Keychain access denied".

| Control | Automation ID | What It Does |
|---|---|---|
| Modal Container | `SigningModalContainer` | Root modal dialog wrapper |
| Agent Origin Label | `AgentOriginBadge` | Displays requesting agent ID (e.g., `Cursor Agent / LangChain`) |
| Requested Action Field | `ActionPayloadDisplay` | Shows the plaintext message requesting signature |
| Policy Match Indicator | `PolicyMatchIndicator` | Badge confirming regex rule match status |
| Signer Address Tag | `SignerAddressTag` | Displays derived `pt...` address of signer |
| Nonce Expiry Timer | `NonceExpiryCountdown` | Visual countdown timer showing remaining TTL (<300s) |
| Raw Envelope Toggle | `ViewRawEnvelopeToggle` | Toggles display of JSON replay envelope |
| Raw Envelope Codeblock | `RawEnvelopeContent` | Text view of structured JSON envelope |
| Approve & Sign Button | `ApproveSignButton` | Approves action, triggers signing, and returns signature |
| Reject Action Button | `RejectActionButton` | Rejects action and emits `USER_REJECTED` code |

#### Screen 2: Stateless Verifier Portal & Inspector (`verifier-portal.html`)
- **Empty State:** Input fields empty, sample quick-fill button available.
- **Loading State:** In-flight indicator displaying "Verifying Ed25519 signature & replay envelope...".
- **Error State:** Banner detailing specific validation error (`EXPIRED_TTL`, `EXPIRED`, `INVALID_SIGNATURE`, `ADDRESS_MISMATCH`).

| Control | Automation ID | What It Does |
|---|---|---|
| Signer Address Input | `VerifierAddressInput` | Text input for `pt...` signer address |
| Message / Envelope Input | `VerifierMessageInput` | Textarea for JSON envelope or message string |
| Base64URL Signature Input | `VerifierSignatureInput` | Text input for 96-byte composite signature |
| Quick Sample Button | `LoadSamplePayloadButton` | Populates inputs with valid test envelope and signature |
| Verify Now Button | `ExecuteVerifyButton` | Dispatches verification to `/signature/verify` |
| Verification Result Banner | `VerificationResultBanner` | Green (Valid) or Red (Invalid) status card |
| Latency Metric Display | `ExecutionLatencyMetric` | Displays execution duration in milliseconds (<10ms) |
| TTL Remaining Gauge | `TtlRemainingGauge` | Visual indicator of remaining envelope validity seconds |
| Extracted Public Key Field | `ExtractedPublicKeyDisplay` | Displays the 32-byte public key unpacked from signature |

#### Screen 3: Identity & Policy Management Console (`key-management.html`)
- **Empty State:** Displayed when OS keychain holds no keys; shows "Initialize Keypair" CTA.
- **Loading State:** Pulsing placeholder skeleton while OS keychain initializes.
- **Error State:** Warning box "OS Keychain locked or unavailable. Falling back to read-only mode.".

| Control | Automation ID | What It Does |
|---|---|---|
| Current Address Box | `ActiveAddressDisplay` | Shows active `pt...` identity address |
| Derivation Path Badge | `DerivationPathBadge` | Displays immutable path `m/44'/7337'/0'/0'/0'` (all hardened, as SLIP-0010 Ed25519 requires) |
| Keychain Status Indicator | `KeychainStatusBadge` | Shows "OS Keychain Active (macOS / Win / Linux)" |
| Refresh Identity Button | `RefreshIdentityButton` | Re-reads public address from OS keychain |
| Regex Policy Textarea | `PolicyEditorTextarea` | Editable JSON configuration of `allowedPatterns` |
| Save Policy Button | `SavePolicyButton` | Writes policy configuration to local disk |
| Test Action Input | `TestPayloadInput` | Input field to test candidate strings against regex rules |
| Test Regex Button | `TestRegexMatchButton` | Evaluates candidate string against active policies |
| Regex Test Result Label | `RegexMatchResultLabel` | Displays "MATCHED (Allowed)" or "BLOCKED (Disallowed)" |

---

## 8. Non-Functional Design

### 8.1 NFR-01: Verification Execution Latency (<10ms local, <50ms HTTP p99)
- **Mechanism:** Direct utilization of native C++ OpenSSL bindings in Node.js `node:crypto` (`ed25519` curve) for signature verification. Memory allocations are minimized by reusing static buffers and zero-copy slicing for the 32-byte public key and 64-byte signature.
- **Measurement:** In-memory benchmark suite executing 1,000 iterations measuring 99th percentile execution time; HTTP test harness running 1,000 requests over local loopback using Jest/Supertest.

### 8.2 NFR-02: Zero Persistent Server State (0 bytes disk/db, 0 outbound sockets)
- **Mechanism:** The verification service has zero database drivers, ORM packages, or file system write handlers. Verification runs purely as a pure math function: `f(address, message, signature) -> boolean`. No sockets are opened during verification.
- **Measurement:** Automated test assertions verifying disk storage delta is 0 bytes and `net.isIP` / outbound socket listeners remain strictly at 0.

### 8.3 NFR-03: Zero Secret Leakage
- **Mechanism:**
  1. `main.ts` inspects `process.env` immediately upon boot and calls `process.exit(1)` if `PTERI_MNEMONIC` is detected.
  2. Mnemonic strings loaded from OS keychains are held only in short-lived local function scopes and never written to logs, debug traces, or MCP `stdout`.
  3. Logging across all MCP routines is diverted strictly to `stderr`.
- **Measurement:** Automated test scanning CLI `stdout`/`stderr` and MCP JSON-RPC transcript streams for BIP39 wordlist tokens.

### 8.4 NFR-04: Regulatory Nomenclature Compliance (NIST SP 800-63B)
- **Mechanism:** All codebase identifiers, comments, Swagger summaries, and documentation use "Cryptographic Agent Identity & Attestation". Terms `MFA` and `Multi-Factor` are strictly banned.
- **Measurement:** Linter rule and automated pre-commit script running regex `\b(MFA|Multi-Factor)\b` across the repository with exit code 1 upon match.

### 8.5 NFR-05: Phase 1 Cloud Cost Floor ($0.00 / month)
- **Mechanism:** Zero remote cloud infrastructure. All execution occurs on developer workstations or self-hosted agent hosts via local Node.js processes.
- **Measurement:** Monthly cloud infrastructure invoice audit showing $0.00 billed.

---

## 9. Risks and Open Questions

### 9.1 Risks
1. **Prompt-Injection Exploits:** Autonomous agents might be tricked into signing malicious payloads that happen to match overly broad regex patterns (e.g., `^transfer:.*$`).
   - *Mitigation:* Deliver strict default policy templates and implement the interactive desktop confirmation modal (FR-09) for high-value actions.
2. **Cross-Platform OS Keystore Inconsistencies:** Headless Linux environments (e.g., CI runners or Docker containers) may lack a running DBus Secret Service daemon.
   - *Mitigation:* Provide clear documentation and graceful fallback error reporting when `libsecret` is inaccessible.
3. **Clock Skew on Replay Envelope:** Developer workstations with inaccurate system clocks could prematurely reject valid envelopes or accept expired ones.
   - *Mitigation:* Allow a tight 5-second clock drift tolerance in envelope TTL validation.

### 9.2 Open Questions
- Which independent cryptographic auditor will validate `@pteri/sdk` prior to launching the Phase 2 hosted quorum gateway?
- What standardized configuration path should MCP clients (Claude Desktop, Cursor) use to specify custom policy files?

---

## 10. Traceability Matrix

| Requirement | Description | Components | Screens | Key Flows |
|---|---|---|---|---|
| **FR-01** | Derivation Path Freeze (`7337`) | Pteri Crypto Core, CLI | Identity & Policy Console | Flow FR-01 |
| **FR-02** | Stateless Signature Verification | Verification Service, Crypto Core | Verifier Portal | Flow FR-02 & FR-03 |
| **FR-03** | Replay Protection Envelope | Envelope Validator, DTO | Verifier Portal, Signing Modal | Flow FR-02 & FR-03 |
| **FR-04** | OS Keychain Secret Retrieval | Keychain Resolver, MCP Server | Identity & Policy Console | Flow FR-04 |
| **FR-05** | MCP Scoped Action Regex Policies | Regex Policy Engine, MCP Server | Identity & Policy Console | Flow FR-05 |
| **FR-06** | Local Binary Executable Packaging | Package Config, Build Scripts | N/A (CLI / MCP runtime) | Flow FR-06, FR-07, FR-08 |
| **FR-07** | Commercial Open-Core Licensing | Package Config, LICENSE | N/A (Legal distribution) | Flow FR-06, FR-07, FR-08 |
| **FR-08** | Plain-English Developer Terms | TERMS.md | N/A (Legal distribution) | Flow FR-06, FR-07, FR-08 |
| **FR-09** | Interactive Action Signing Modal | MCP Server, UI Client | Interactive Signing Approval Modal | Screen 1 Specs |
| **FR-10** | Hosted Quorum Gateway ($199/mo) | Phase 2 Hosted Gateway (Future) | N/A (Phase 2 scope) | Architecture Tier 3 |
| **NFR-01** | Verification Latency (<50ms) | Verification Service, Crypto Core | Verifier Portal | Section 8.1 |
| **NFR-02** | Zero Persistent Server State | Verification Service | Verifier Portal | Section 8.2 |
| **NFR-03** | Zero Secret Leakage | Keychain Resolver, MCP Server | Identity Console, Signing Modal | Section 8.3 |
| **NFR-04** | Nomenclature Compliance | All documentation & code | All screens | Section 8.4 |
| **NFR-05** | Phase 1 Cloud Cost Floor ($0) | All Phase 1 modules | All screens | Section 8.5 |
