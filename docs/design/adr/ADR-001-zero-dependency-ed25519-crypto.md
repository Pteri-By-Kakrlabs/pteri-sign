# ADR-001: Zero-Dependency Ed25519 Cryptography via Node.js Built-Ins

## Status
Accepted

## Context
Pteri requires high-throughput, deterministic cryptographic signature generation and stateless verification for autonomous AI agents. Existing commercial platforms enforce metered monthly signature quotas (e.g. 50,000 transactions) and steep overage fees ($0.01 per signature). Furthermore, cloud key management systems introduce recurring monthly hosting bills and attack vectors. The project requires zero cloud infrastructure expenses ($0.00/mo) and sub-10ms local verification latency while maintaining zero external runtime dependencies.

## Considered Options
1. **Option 1: Web3 / secp256k1 Libraries (`ethers`, `@solana/web3.js`, `tweetnacl`)**
   - *Pros:* Widely used in cryptocurrency applications.
   - *Cons:* Adds multi-megabyte dependency trees, frequent security supply chain vulnerabilities, native node-gyp compilation hurdles across Windows/macOS/Linux, and slower execution.
2. **Option 2: Cloud Key Vaults (AWS KMS, GCP Cloud KMS, HashiCorp Vault)**
   - *Pros:* Managed hardware security modules (HSM).
   - *Cons:* Violates the $0.00 cloud cost mandate, introduces network roundtrip latencies (50-200ms), and creates vendor lock-in.
3. **Option 3: Pure Native `node:crypto` with Ed25519 & PBKDF2 Built-Ins**
   - *Pros:* 100% zero external dependencies, native C++ OpenSSL execution speed (<5ms per verification), deterministic SLIP-0010 key derivation, and built-in cross-platform stability.
   - *Cons:* Requires embedding the 32-byte public key directly into the 96-byte signature payload because Ed25519 signatures do not support public key recovery.

## Decision
Adopt **Option 3: Pure Native `node:crypto` with Ed25519**. Permanently lock `PTERI_COIN_TYPE = 7337` (`m/44'/7337'/0'/0/0`) and package a composite 96-byte Base64URL signature block (`32-byte public key || 64-byte signature`).

## Consequences
- **Positive:**
  - Achieves $0.00 monthly infrastructure operating cost.
  - Microsecond-level signature verification meeting <10ms local p99 and <50ms HTTP p99.
  - Eliminates node-gyp compilation issues across client developer environments.
- **Negative:**
  - Signature payload size is 96 bytes (128 characters Base64URL) instead of 64 bytes due to embedded public key.
