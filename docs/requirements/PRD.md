> **Product Requirements Document** · Pteri, a security tool for humans and agents · version 1 · Approved 23 Nov 2026

# PRD: Pteri, a security tool for humans and agents

## 1. Overview: the problem, the product in two sentences, why now
High-throughput autonomous AI agents rapidly exceed commercial signature limits like Privy's 50,000 monthly transaction ceiling, triggering platform fees of $2,000 per month and $0.01 per-signature overages. Cloud-dependent attestation solutions introduce recurring infrastructure costs, centralized key exposure, and vendor lock-in.

Pteri is a zero-dependency, local-first cryptographic attestation tool and Model Context Protocol (MCP) server for autonomous AI agents and backend developers. It provides deterministic Ed25519 message signing and stateless verification at zero infrastructure cost without cloud accounts or third-party databases.

Autonomous agent adoption is surging, creating immediate security demands for prompt-injection defense and replay protection. Shipping an unmetered, local open-core developer wedge in December 2026 captures market share before commercial hosted tiers arrive.

## 2. Users and personas: who it's for, their main need
- **Autonomous AI Agent Developer:** Engineers building agentic workflows using frameworks like LangChain, AutoGen, or Cursor. They need an unmetered, zero-cost signing tool that integrates with MCP and prevents key leakage.
- **Backend / Platform Security Engineer:** Engineers responsible for validating agent action integrity. They need fast, stateless verification with mandatory replay protection and auditability without maintaining database state.

## 3. Goals and non-goals
### Goals
- Deliver a local Ed25519 signing engine running 100% locally with Node.js built-ins at $0.00 cloud cost.
- Provide a stateless verification endpoint executing in under 50ms p99 with zero persistent database storage.
- Prevent signature replay attacks using structured envelopes (`nonce`, `timestamp`, `expiresAt` < 300s).
- Eliminate plaintext seed phrases by fetching signing credentials directly from host OS keychains.
- Guard agent signing actions via Model Context Protocol (MCP) regex pattern allowlists.
- Re-license the core codebase under Apache-2.0 with preconfigured local executable binaries.

### Non-goals
- Building static code vulnerability or application security audit scanners.
- Implementing cloud databases (DynamoDB, PostgreSQL, Redis) during Phase 1.
- Supporting WebAuthn or browser biometric FIDO2 hardware passkeys in the initial release.
- Marketing the tool as Multi-Factor Authentication (MFA); it operates strictly as single-factor cryptographic attestation under NIST SP 800-63B.
- Building payment processing or Stripe billing integrations for Phase 1.

## 4. Success metrics
| Metric | Target | How it's measured |
|---|---|---|
| Phase 1 Cloud Cost | $0.00 / month | Monthly cloud hosting infrastructure invoices |
| Local Verification Latency | < 10ms p99 | Automated local performance benchmark suites |
| HTTP Verification Latency | < 50ms p99 | Load tests on `POST /signature/verify` |
| Persistent Server State | 0 bytes | Server memory and disk usage metrics during verification |
| Launch Timeline | December 2026 | Date of open-core CLI and MCP executable delivery |
| Regulatory Nomenclature Compliance | 0 occurrences | Automated repository scans for "MFA" or "Multi-Factor" |

## 5. User stories
| ID | As a… | I want… | So that… | Priority | Requirements |
|---|---|---|---|---|---|
| US-01 | AI agent developer | to sign messages locally via an MCP tool | my autonomous agent generates cryptographic proof without paying SaaS per-signature fees. | Must | FR-01, FR-06, NFR-03, NFR-05 |
| US-02 | Backend engineer | to verify Ed25519 signatures statelessly | I can validate agent actions in real time without querying an external database or network service. | Must | FR-02, NFR-01, NFR-02 |
| US-03 | Security engineer | to require nonces, timestamps, and TTLs on signed envelopes | malicious actors cannot capture and replay valid agent attestations. | Must | FR-03, NFR-02 |
| US-04 | AI agent developer | my seed phrase retrieved directly from my OS credential manager | private keys never sit in plaintext configuration files or environment variables. | Must | FR-04, NFR-03 |
| US-05 | Security engineer | to enforce regex allowlists on agent actions | prompt-injection attacks cannot force agents to sign arbitrary payloads outside defined policy. | Must | FR-05, NFR-03 |
| US-06 | Enterprise developer | the codebase distributed under Apache-2.0 with clear terms | my company can adopt the open-core tooling commercially without licensing ambiguity. | Must | FR-07, FR-08, NFR-04 |
| US-07 | AI agent developer | an interactive system signing modal | humans can manually approve high-risk agent signing operations in real time. | Should | FR-09 |
| US-08 | Enterprise team lead | a hosted multi-party quorum gateway | teams can require multi-signature approvals via webhooks and centralized audit logging. | Could | FR-10 |

## 6. Scope
### In scope
- **Hardcoded Derivation Path:** Permanently lock `PTERI_COIN_TYPE = 7337` in core cryptography modules (FR-01).
- **Stateless Verification:** Zero-state `POST /signature/verify` endpoint returning verified status under 20ms (FR-02).
- **Replay Protection:** Envelope validation enforcing `nonce`, `timestamp`, and `expiresAt` with TTL < 300s (FR-03).
- **OS Keystore Integration:** Secure credential retrieval via macOS Keychain, Windows Credential Manager, or Linux Secret Service (FR-04).
- **Policy Enforcement:** Scoped regex action pattern validation inside the MCP server tool handlers (FR-05).
- **Executable Packaging:** Node.js executable `bin` distribution for `pteri` and `pteri-mcp` (FR-06).
- **Licensing and Legal:** Conversion to Apache-2.0 license and creation of a plain-English developer EULA under 1,200 words (FR-07, FR-08).
- **Interactive Modals (v1.1):** Desktop OS notification signing prompts for interactive confirmation (FR-09).
- **Hosted Quorum Gateway (Phase 2):** $199/month commercial multi-party quorum service with webhooks and audit logs (FR-10).

### Out of scope
- Application security code vulnerability scanning.
- Cloud databases, hosted user accounts, and session stores for Phase 1.
- WebAuthn, FIDO2, and biometric browser passkeys.
- Phase 1 Slack or webhook notification integrations.
- Phase 1 payment processing and subscription billing systems.

## 7. Release plan
1. **Core Crypto & Licensing Freeze:** Lock `PTERI_COIN_TYPE = 7337`, switch package license to Apache-2.0, commit standard `LICENSE` file, and draft the developer EULA disclaiming agent prompt-injection liability.
2. **Replay Protection Implementation:** Implement the structured envelope schema (`nonce`, `timestamp`, `expiresAt`) in `src/signature/signature.dto.ts` and add TTL validation logic to the verification service.
3. **MCP Security Hardening:** Integrate native OS keychain credential resolution into `src/mcp/main.ts` and add regex policy allowlists to `src/mcp/pteri-mcp.ts`.
4. **Binary Packaging & Build:** Configure `bin` fields in `package.json`, include `scripts/pteri.ts` in `tsconfig.build.json`, and run local build validation.
5. **Phase 1 Developer Launch (December 2026):** Release free open-core CLI and MCP server running 100% locally at $0.00 cloud operating cost.
6. **v1.1 Interactive Human-in-the-Loop Update:** Ship system tray and OS desktop approval modals for interactive agent signing.
7. **Phase 2 Hosted Quorum Gateway:** Complete an external security audit of `@pteri/sdk` and launch the $199/month hosted multi-party approval gateway.

## 8. Risks, assumptions and open questions
### Risks
- **Prompt-Injection Exploits:** Prompt-injection attacks might manipulate agents into signing actions permitted by regex policies before human-in-the-loop modals ship in v1.1.
- **Conversion Lag:** Developers may adopt the unmetered local tool without converting to the $199/month hosted gateway.
- **Cross-Platform OS Keystore Inconsistencies:** Discrepancies across Windows Credential Manager, macOS Keychain, and Linux Secret Service might trigger secret resolution errors on unsupported workstation configurations.

### Assumptions
- Developers will adopt the software through local package linking or local tarballs prior to a public npm registry release.
- Cloud operating expenses for the Phase 2 hosted quorum gateway will remain at or below $25 per tenant per month.
- AI-assisted development tooling costs during Phase 1 will not exceed $15.
- Target end users are autonomous AI agent developers and MCP client users rather than retail crypto users.
- Developers have a supported OS credential store configured on their local systems (assumption).

### Open questions
- Which independent security firm will conduct the code audit of `@pteri/sdk` before launching the Phase 2 commercial gateway?
- Which AI agent framework maintainers (such as LangChain, AutoGen, or Cursor) will be prioritized for initial distribution partnerships?

## Changelog
- **v1** (23 Nov 2026, Pteri, a security tool for humans and agents): Initial baseline release of the Software Requirements Specification based on the board decisions of November 23, 2026.
