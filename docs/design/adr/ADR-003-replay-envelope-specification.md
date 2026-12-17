# ADR-003: Replay Envelope Specification with Strict 300s TTL

## Status
Accepted

## Context
Stateless signature verification operates without querying databases or checking stateful transaction registries. Without state, malicious actors who intercept a signed agent attestation could replay it indefinitely against backend verifiers. Pteri must prevent signature replay attacks ([FR-03]) while maintaining completely stateless backend verification ([FR-02], [NFR-02]).

## Considered Options
1. **Option 1: Centralized Nonce Database (Redis / PostgreSQL)**
   - *Pros:* Absolute replay protection for arbitrary lifetimes.
   - *Cons:* Violates the zero-cloud-cost ($0.00/mo) and zero-persistent-state constraints, adding storage overhead and network latency.
2. **Option 2: Plain Timestamp in Signed Payload**
   - *Pros:* Stateless verification.
   - *Cons:* Lacks uniqueness (nonces) and variable expiration boundaries, making clock drift management difficult.
3. **Option 3: Structured Replay Protection Envelope (`nonce`, `timestamp`, `expiresAt` <= 300s)**
   - *Pros:* Enforces both uniqueness and bounded validity windows without persistent storage. Verifiers reject expired envelopes statelessly and can maintain a tiny, sliding-window in-memory Bloom filter/set for the maximum 300-second window if duplicate detection is required within the TTL.
   - *Cons:* Requires synchronized clocks between signing agents and verifiers.

## Decision
Adopt **Option 3: Structured Replay Protection Envelope** with mandatory `nonce`, `timestamp`, and `expiresAt` fields. The maximum permissible TTL (`expiresAt - timestamp`) is capped at 300 seconds (5 minutes).

## Consequences
- **Positive:**
  - 100% stateless verification with zero persistent storage requirements.
  - Cryptographic defense against replay attacks.
- **Negative:**
  - Payloads created with clock skew exceeding 300 seconds will be rejected.

## Implementation (Dec 2026)
Implemented in `@pteri/sdk` (`signEnvelope`, `verifyEnvelope`, `MemoryNonceStore`). Timestamps are Unix epoch milliseconds, default clock skew is ±30 s, and envelopes use their own signing prefix (`Pteri Signed Envelope:\n`) so a plain message signature can never be replayed as an envelope. Optional `audience` binds an envelope to one verifier. The byte format is specified in [docs/SPEC.md](../../SPEC.md).
