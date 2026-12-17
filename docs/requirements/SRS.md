> **Software Requirements Specification** · Pteri, a security tool for humans and agents · version 1 · Approved 23 Nov 2026

# SRS: Pteri, a security tool for humans and agents

## 1. Introduction: purpose, scope, definitions

### 1.1 Purpose
This document specifies the software requirements for Pteri (Phase 1), a local cryptographic identity and attestation tool for autonomous AI agents and backend developers. It defines functional behaviors, performance boundaries, and architectural constraints ahead of the December 2026 launch.

### 1.2 Scope
Pteri provides zero-dependency, local-first Ed25519 cryptographic signing and verification via a command-line interface (CLI) and a Model Context Protocol (MCP) server. Phase 1 runs entirely on local developer workstations with zero cloud infrastructure operating cost. Out of scope for Phase 1 are application security scanning, hosted databases, WebAuthn/FIDO2 hardware passkeys, human-in-the-loop modal dialogs, and cloud-hosted approval gateways.

### 1.3 Definitions
- **Agent:** An autonomous software program running via an LLM or framework (e.g., LangChain, AutoGen, Cursor) executing automated actions.
- **MCP:** Model Context Protocol; an open standard for connecting AI models to local tools and resources via standard input/output (`stdio`).
- **NIST SP 800-63B Single-Factor Attestation:** A digital identity verification standard establishing that possession of a static cryptographic key constitutes single-factor proof of possession, not multi-factor authentication (MFA).
- **Coin Type 7337:** The SLIP-0044 coin type (BIP44 level 2) index designating the deterministic HD wallet derivation sequence reserved for Pteri keys.
- **Base64URL:** An RFC 4648 URL-safe text encoding scheme without padding characters.
- **Replay Protection Envelope:** A JSON metadata wrapper containing a random string (`nonce`), an epoch timestamp, and an expiration boundary (`expiresAt`).

## 2. Overall description: product perspective, user classes, operating environment, constraints, assumptions

### 2.1 Product perspective
Pteri is an open-core, developer-facing cryptographic engine distributed as an Apache-2.0 licensed local tool. It acts as an unmetered, zero-cloud alternative to hosted SaaS signing platforms (such as Privy, which enforces a 50,000 monthly signature ceiling, a $2,000/month platform fee, and $0.01 per signature overages). Phase 1 provides local cryptographic signing and stateless verification at $0.00 cloud cost; Phase 2 introduces an optional $199/month hosted multi-party quorum gateway.

### 2.2 User classes
- **Autonomous Agent Engineers:** Developers building AI agents who need deterministic proof of agent actions without paying volume-based signing fees.
- **MCP Client Operators:** Users running AI desktop environments (e.g., Claude Desktop, Cursor) requiring secure, policy-bounded tool calling for local signing keys.
- **Backend Verifiers:** Automated services verifying incoming signed payloads via local execution or stateless HTTP endpoints.

### 2.3 Operating environment
- **Runtimes:** Node.js (current LTS) running locally on developer hardware.
- **Operating Systems:** Windows (Windows Credential Manager), macOS (macOS Keychain), and Linux (Secret Service API / libsecret).
- **Network Ports:** Localhost HTTP port for local verification services (default port 3000 (assumption)).
- **Protocol:** JSON-RPC over `stdio` for MCP communication.

### 2.4 Constraints
- **Zero Cloud Costs:** Phase 1 production infrastructure expenses must equal $0.00.
- **Nomenclature Restrictions:** The acronym "MFA" and phrase "Multi-Factor" are strictly prohibited in code, specifications, and documentation under NIST SP 800-63B legal guidelines.
- **Stateless Verification:** Verification operations must not write to or read from persistent disks, relational databases, or remote endpoints.
- **Token Budget:** Agent token spend for building Phase 1 components must remain at or below $15.
- **Launch Deadline:** All Phase 1 deliverables must ship by December 2026 within a 4-week sprint.

### 2.5 Assumptions
- Developers will install the software via local package linking (`npm link`) or local tarballs before public registry publishing.
- Monthly operating costs for the Phase 2 hosted policy gateway will not exceed $25 per tenant.
- Operating system credential stores are installed, initialized, and accessible on the host machine.
- Target end users are autonomous software agents and tool developers, not human retail cryptocurrency consumers.

## 3. Functional requirements

### FR-01 · Permanent Derivation Path Freeze
- **Priority:** Must | **Owner:** Engineering | **Status:** Exists
- **Description:** The cryptographic engine derives keys using a permanently hardcoded SLIP-0044 coin type constant.
- **Acceptance criteria:**
  - **AC-01.1** Given `packages/sdk/src/wallet.ts`, When inspected by a compiler or linter, Then the constant `PTERI_COIN_TYPE` equals exactly `7337` and contains no placeholder comments.
  - **AC-01.2** Given a known test mnemonic, When a child key is generated via `@pteri/sdk`, Then the derivation path matches `m/44'/7337'/0'/0'/0'` (all hardened, as SLIP-0010 Ed25519 requires).

### FR-02 · Stateless Signature Verification
- **Priority:** Must | **Owner:** Engineering | **Status:** Exists
- **Description:** The system verifies Ed25519 signatures against embedded Base64URL public keys without persistence or external network lookups.
- **Acceptance criteria:**
  - **AC-02.1** Given a valid Base64URL-encoded Ed25519 signature payload, When submitted to `POST /signature/verify`, Then the endpoint returns HTTP 200 with `{ "valid": true }` in under 20ms.
  - **AC-02.2** Given a verification request, When processed by the runtime, Then disk writes and external network sockets opened equal exactly 0.

### FR-03 · Replay Protection Envelope
- **Priority:** Must | **Owner:** Legal | **Status:** Partly
- **Description:** Verification payloads enforce a structured envelope containing a unique nonce, generation timestamp, and TTL expiration.
- **Acceptance criteria:**
  - **AC-03.1** Given a signing payload lacking `nonce`, `timestamp`, or `expiresAt` in `src/signature/signature.dto.ts`, When submitted to verification, Then the service rejects the request with HTTP 400.
  - **AC-03.2** Given a payload where `expiresAt` minus `timestamp` exceeds 300 seconds, When submitted to verification, Then the service rejects the request with validation code `EXPIRED_TTL`.
  - **AC-03.3** Given a payload where `expiresAt` is less than the current system time, When submitted to verification, Then the service rejects the payload with `{ "valid": false, "reason": "EXPIRED" }`.

### FR-04 · OS Keychain Secret Retrieval
- **Priority:** Must | **Owner:** Engineering | **Status:** New
- **Description:** The MCP server retrieves cryptographic seeds directly from the host operating system credential manager and blocks cleartext environment variable inputs.
- **Acceptance criteria:**
  - **AC-04.1** Given an execution environment with `PTERI_MNEMONIC` present in process environment variables, When `src/mcp/main.ts` initializes, Then the process logs an error and exits with non-zero exit code 1.
  - **AC-04.2** Given valid credentials stored in macOS Keychain, Windows Credential Manager, or Linux Secret Service, When `src/mcp/main.ts` boots, Then the secret is loaded into memory without writing to temporary disk files.

### FR-05 · MCP Scoped Action Regex Policies
- **Priority:** Must | **Owner:** Marketing | **Status:** New
- **Description:** The MCP tool validates outbound message signing targets against preconfigured regular expression allowlists.
- **Acceptance criteria:**
  - **AC-05.1** Given an MCP tool request to `sign_message` containing a payload matching a defined regex rule, When processed, Then the tool returns a Base64URL Ed25519 signature.
  - **AC-05.2** Given an MCP tool request to `sign_message` containing a payload that fails all defined regex rules, When processed, Then the tool aborts execution and returns an `ACTION_DISALLOWED` error.

### FR-06 · Local Binary Executable Packaging
- **Priority:** Must | **Owner:** DevOps | **Status:** Partly
- **Description:** The project packages native executable entries for both the developer CLI and the MCP server.
- **Acceptance criteria:**
  - **AC-06.1** Given `package.json`, When parsed, Then the `bin` field maps `pteri` to executable CLI output and `pteri-mcp` to executable MCP output.
  - **AC-06.2** Given `tsconfig.build.json`, When `npm run build` executes, Then compiled output files are generated in `dist/` with executable shebang lines (`#!/usr/bin/env node`) intact.

### FR-07 · Commercial Open-Core Licensing
- **Priority:** Must | **Owner:** Legal | **Status:** Partly
- **Description:** The repository codebase is relicensed under the Apache 2.0 open-source standard.
- **Acceptance criteria:**
  - **AC-07.1** Given `package.json`, When read, Then the `"license"` attribute has the exact value `"Apache-2.0"`.
  - **AC-07.2** Given the repository root, When checked, Then a file named `LICENSE` exists and contains the full text of the Apache License Version 2.0.

### FR-08 · Plain-English Developer Terms
- **Priority:** Must | **Owner:** Legal | **Status:** New
- **Description:** A non-custodial legal disclaimer is provided to limit liability arising from autonomous prompt injections.
- **Acceptance criteria:**
  - **AC-08.1** Given `TERMS.md` in the root repository, When analyzed with a text word counter, Then the total word count is strictly less than 1,200 words.
  - **AC-08.2** Given `TERMS.md`, When analyzed for readability, Then the Flesch Reading Ease score measures greater than or equal to 60.
  - **AC-08.3** Given `TERMS.md`, When checked for key terms, Then it contains explicit clauses disclaiming liability for prompt injection and autonomous agent transactions.

### FR-09 · Interactive Action Signing Modal
- **Priority:** Should | **Owner:** Marketing | **Status:** New
- **Description:** A system-native OS prompt requests explicit human approval prior to executing high-risk signing actions.
- **Acceptance criteria:**
  - **AC-09.1** Given an unverified agent signing request tagged high-risk (assumption), When triggered, Then an OS dialog window appears on the desktop within 500ms.
  - **AC-09.2** Given the OS dialog is rejected by the human user, When the response returns to the caller, Then signing aborts and emits status code `USER_REJECTED`.

### FR-10 · Hosted Quorum Gateway ($199/mo)
- **Priority:** Could | **Owner:** Finance | **Status:** New
- **Description:** A commercial cloud service provides multi-party threshold signature collection and Slack/webhook approval workflows.
- **Acceptance criteria:**
  - **AC-10.1** Given the Phase 2 gateway tier, When an organization registers, Then recurring billing is configured at exactly $199 per month.
  - **AC-10.2** Given a signing request requiring quorum, When webhook approvals reach threshold count *k*-of-*n* (assumption), Then the gateway outputs a finalized threshold signature payload.

## 4. Non-functional requirements

### NFR-01 · Verification Execution Latency
- **Priority:** Must | **Owner:** Engineering | **Status:** New
- **Description:** In-memory and HTTP signature verification must execute within strict latency boundaries.
- **Acceptance criteria:**
  - **AC-NFR-01.1** Given 1,000 continuous local cryptographic verification operations, When executed on standard hardware, Then the 99th percentile latency is less than 10ms.
  - **AC-NFR-01.2** Given 1,000 HTTP POST verification requests to `/signature/verify`, When benchmarked under local loopback, Then the 99th percentile latency is less than 50ms.

### NFR-02 · Zero Persistent Server State
- **Priority:** Must | **Owner:** Engineering | **Status:** New
- **Description:** The verification engine must operate completely statelessly.
- **Acceptance criteria:**
  - **AC-NFR-02.1** Given a running verification instance, When 5,000 requests are processed, Then resident database size and disk storage allocation increase by exactly 0 bytes.
  - **AC-NFR-02.2** Given execution of verification requests, When monitoring active outbound sockets, Then outbound network calls equal exactly 0.

### NFR-03 · Zero Secret Leakage
- **Priority:** Must | **Owner:** Security | **Status:** New
- **Description:** Seed phrases and private keys must never escape to insecure channels or logs.
- **Acceptance criteria:**
  - **AC-NFR-03.1** Given execution of all CLI commands (`new`, `restore`, `sign`, `verify`), When inspecting standard output and standard error, Then 0 occurrences of BIP39 mnemonic strings appear in the logs.
  - **AC-NFR-03.2** Given an active MCP stdio session, When tracing output messages, Then 0 occurrences of private keys or unencrypted seed words appear in transcript streams.

### NFR-04 · Regulatory Nomenclature Compliance
- **Priority:** Must | **Owner:** Legal | **Status:** New
- **Description:** The codebase and marketing materials must align strictly with NIST SP 800-63B attestation phrasing.
- **Acceptance criteria:**
  - **AC-NFR-04.1** Given a global regex scan for `\bMFA\b` and `\bMulti-Factor\b` across all files in `src/`, `docs/`, and `README.md`, When executed, Then exactly 0 matches are found.
  - **AC-NFR-04.2** Given the OpenAPI schema at `/docs`, When retrieved, Then all occurrences of identity terms display "Cryptographic Agent Identity & Attestation".

### NFR-05 · Phase 1 Cloud Cost Floor
- **Priority:** Must | **Owner:** Finance | **Status:** New
- **Description:** The Phase 1 developer tool release must require zero cloud infrastructure operating expenditure.
- **Acceptance criteria:**
  - **AC-NFR-05.1** Given the Phase 1 infrastructure billing reports for December 2026, When audited, Then total cloud hosting charges sum to exactly $0.00.

## 5. External interfaces

### 5.1 User interface
- **Command-Line Interface (`pteri`):** Terminal interface exposing commands:
  - `pteri new`: Initializes a new BIP39 keypair and registers it in the local OS keychain.
  - `pteri restore`: Restores a keypair from user-provided mnemonic input directly into the local OS keychain.
  - `pteri sign <message>`: Signs an input message string using the local keychain credential.
  - `pteri verify <payload>`: Validates a signed payload string locally.

### 5.2 APIs and services
- **Model Context Protocol (`pteri-mcp`):** Standard input/output (`stdio`) JSON-RPC interface providing tool integrations:
  - `verify_message`: Verifies message signatures and replay envelopes.
  - `inspect_signature`: Parses public keys, nonces, and timestamps from Base64URL signature blocks.
  - `get_my_address`: Emits the active Ed25519 identity address.
  - `sign_message`: Checks regex policy and signs an authorized string.
- **Stateless HTTP REST API:** NestJS endpoint exposing:
  - `POST /signature/verify`: Validates payload signature, address, and TTL envelope.
  - `GET /docs`: Serves OpenAPI/Swagger specification documentation.

### 5.3 Hardware
- **Local Workstation Keystores:** Direct integration with hardware-backed credential APIs:
  - Windows: Windows Credential Manager (`wincred`).
  - macOS: Apple Keychain Services API.
  - Linux: Freedesktop Secret Service API via `libsecret`.

## 6. Data and storage

### 6.1 Cryptographic specifications
- **Key Algorithm:** Ed25519 (Edwards-curve Digital Signature Algorithm over Curve25519).
- **Derivation Path:** `m/44'/7337'/0'/0'/0'` (all hardened, as SLIP-0010 Ed25519 requires) (SLIP-0044 coin type 7337).
- **Seed Standard:** BIP-0039 12- or 24-word mnemonics.
- **Signature Output:** Base64URL-encoded strings consisting of the 64-byte Ed25519 signature appended with the 32-byte public key.

### 6.2 Data structures
- **Replay Protection Envelope Schema:**
  ```json
  {
    "message": "string",
    "nonce": "string (UUIDv4 or cryptographic hex string)",
    "timestamp": 1795737600,
    "expiresAt": 1795737800
  }
  ```
- **Policy Configuration Schema:**
  ```json
  {
    "allowedPatterns": [
      "^agent:action:(read|list)$",
      "^transfer:0x[a-fA-F0-9]{40}:limit:50$"
    ]
  }
  ```

### 6.3 Storage rules
- **Host Workstation:** Keys are stored exclusively inside native OS keychain stores. Plaintext `.env` seed storage is prohibited.
- **Runtime Persistence:** No database engines (PostgreSQL, DynamoDB, Redis) are provisioned. In-memory data structures are freed upon process termination.

## 7. Traceability

| Requirement | Title | Priority | User stories |
|---|---|---|---|
| FR-01 | Permanent Derivation Path Freeze | Must | As an agent developer, I need permanent wallet derivation paths so my addresses remain stable across upgrades. |
| FR-02 | Stateless Signature Verification | Must | As a backend verifier, I need fast signature validation without hosting databases or maintaining network connections. |
| FR-03 | Replay Protection Envelope | Must | As a compliance officer, I need signed messages to contain nonces and TTL limits to block replay attacks. |
| FR-04 | OS Keychain Secret Retrieval | Must | As an autonomous agent host, I need keys loaded from the OS keychain so credentials are never exposed in environment variables. |
| FR-05 | MCP Scoped Action Regex Policies | Must | As a security engineer, I need strict regex constraints on agent tool actions so unauthorized commands are blocked. |
| FR-06 | Local Binary Executable Packaging | Must | As a developer, I need runnable CLI and MCP executable binaries so I can link and run the tools locally without setup overhead. |
| FR-07 | Commercial Open-Core Licensing | Must | As an enterprise adopter, I need the codebase under Apache 2.0 so my company can use the tool without proprietary legal risks. |
| FR-08 | Plain-English Developer Terms | Must | As legal counsel, I need clear terms disclaiming prompt injection liability so the organization is protected from agent misuse. |
| FR-09 | Interactive Action Signing Modal | Should | As an operator, I want interactive desktop prompts for high-risk actions so I can stop unintended agent executions. |
| FR-10 | Hosted Quorum Gateway ($199/mo) | Could | As an enterprise team, I want a hosted multi-party approval service so sensitive transactions require multiple signers. |
| NFR-01 | Verification Execution Latency | Must | As a high-throughput verifier, I need sub-50ms verification so my verification throughput is not throttled. |
| NFR-02 | Zero Persistent Server State | Must | As an infrastructure engineer, I need stateless operation so verification requires zero ongoing storage maintenance. |
| NFR-03 | Zero Secret Leakage | Must | As an auditor, I need mnemonic seeds kept out of standard logs so credentials cannot be captured from process output. |
| NFR-04 | Regulatory Nomenclature Compliance | Must | As a compliance officer, I need the product accurately framed as single-factor attestation to meet NIST regulations. |
| NFR-05 | Phase 1 Cloud Cost Floor | Must | As a finance controller, I need the Phase 1 release to maintain a $0.00 cloud cost floor to conserve operating runway. |

## Changelog
- **v1** (23 Nov 2026, Pteri, a security tool for humans and agents): Initial baseline release of the Software Requirements Specification based on the board decisions of November 23, 2026.
