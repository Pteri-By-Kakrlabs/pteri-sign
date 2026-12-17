# ADR-004: Scoped Regex Policy Engine for Agent Prompt-Injection Defense

## Status
Accepted

## Context
Autonomous AI agents interacting with LLMs are vulnerable to prompt-injection attacks where adversarial inputs trick the agent into requesting digital signatures for unauthorized actions (e.g., signing a funds transfer or deleting resources). The MCP signing tool must enforce strict local guardrails to prevent unauthorized signing operations ([FR-05]).

## Considered Options
1. **Option 1: Unrestricted Signing (`sign_message` signs any string)**
   - *Pros:* Highly flexible for developers.
   - *Cons:* Leaves agents completely vulnerable to prompt injection; any LLM hijack can produce valid cryptographic attestations for arbitrary payloads.
2. **Option 2: Remote Authorization Gateway / Human Approval on Every Action**
   - *Pros:* Maximum human oversight.
   - *Cons:* Breaks autonomous high-throughput agent workflows and introduces cloud infrastructure dependencies.
3. **Option 3: Local Scoped Regex Allowlist (`allowedPatterns`) with Fail-Closed Logic**
   - *Pros:* Zero latency overhead, fully configurable per project via local JSON, fail-closed security (unmatched payloads rejected with `ACTION_DISALLOWED`), and zero cloud dependencies.
   - *Cons:* Developers must define and maintain regex patterns matching their intended agent action schemas.

## Decision
Adopt **Option 3: Local Scoped Regex Allowlist**. All MCP tool invocations to `sign_message` must pass at least one regular expression defined in `allowedPatterns` before the cryptographic signing core is invoked.

## Consequences
- **Positive:**
  - Protects private signing keys against unauthorized prompt-injected signing requests.
  - Operates purely in-memory with zero network or cloud costs.
- **Negative:**
  - Requires developers to configure well-formed regex patterns for their agent workflows.

## Implementation (Dec 2026)
Implemented in `@pteri/mcp` as `PTERI_MCP_ALLOWED_PATTERNS` (JSON array). Patterns are anchored (`^(?:…)$`) so they must match the whole input, apply to both `sign_message` and `sign_envelope`, and are checked before the key is used. For backward compatibility the allowlist is optional in 0.1.0; the server warns on stderr when signing is enabled without one. Making it mandatory is tracked for 0.2.0.
