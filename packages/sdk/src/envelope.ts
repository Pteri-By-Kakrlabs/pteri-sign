/**
 * Replay-protected envelopes (ADR-003).
 *
 * A plain signature proves who signed a message, but anyone who sees it can
 * present it again later. An envelope binds the payload to a random nonce and
 * a short validity window (at most 300 s), and optionally to an audience, so a
 * captured signature is useless elsewhere or later. Verification is stateless;
 * add a NonceStore to also reject duplicates inside the window.
 */
import { bytesToBase64url } from './encoding.js';
import { ENVELOPE_PREFIX, isAddress, signerAddress, verifyWithPrefix } from './keys.js';
import { PteriSigner } from './signer.js';
import { randomBytes } from './webcrypto.js';

export const ENVELOPE_VERSION = 1;
/** Hard upper bound on expiresAt - timestamp. */
export const MAX_ENVELOPE_TTL_MS = 300_000;
export const DEFAULT_ENVELOPE_TTL_MS = 60_000;
export const DEFAULT_CLOCK_SKEW_MS = 30_000;

const NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;
const MAX_AUDIENCE = 256;

export interface Envelope {
  v: 1;
  /** The data being attested. Use JSON.stringify() for structured data. */
  payload: string;
  /** Random, unique per envelope (base64url, 16–128 chars). */
  nonce: string;
  /** Issued-at, Unix epoch milliseconds. */
  timestamp: number;
  /** Expiry, Unix epoch milliseconds. expiresAt - timestamp <= 300 000. */
  expiresAt: number;
  /** Optional intended verifier (e.g. "api.example.com"). Stops cross-service replay. */
  audience?: string;
}

export interface SignedEnvelope {
  envelope: Envelope;
  /** Address of the signer. */
  address: string;
  /** Pteri signature over canonicalizeEnvelope(envelope) with the envelope prefix. */
  signature: string;
}

export interface CreateEnvelopeOptions {
  /** Validity window in ms. Default 60 000, max 300 000. */
  ttlMs?: number;
  audience?: string;
  /** Override the random nonce (mainly for tests). */
  nonce?: string;
  /** Override the clock (ms). */
  now?: number;
}

export type EnvelopeErrorCode =
  | 'MALFORMED'
  | 'UNSUPPORTED_VERSION'
  | 'TTL_TOO_LONG'
  | 'NOT_YET_VALID'
  | 'EXPIRED'
  | 'AUDIENCE_MISMATCH'
  | 'ADDRESS_MISMATCH'
  | 'BAD_SIGNATURE'
  | 'REPLAYED'
  | 'NONCE_STORE_ERROR';

export type VerifyEnvelopeResult =
  | { valid: true; envelope: Envelope; signer: string }
  | { valid: false; reason: EnvelopeErrorCode; signer: string | null };

/**
 * Remembers nonces until they expire. checkAndSet must be atomic: return true
 * if the key was new (and is now stored), false if it was already present.
 * Throwing makes verification fail closed with NONCE_STORE_ERROR.
 * Implement it over Redis (SET key 1 PX ttl NX), a database, etc.
 */
export interface NonceStore {
  checkAndSet(key: string, expiresAt: number, now: number): boolean | Promise<boolean>;
}

export interface VerifyEnvelopeOptions {
  /** Current time in ms. Default Date.now(). */
  now?: number;
  /** Reject envelopes whose window is longer than this. Default and max 300 000. */
  maxTtlMs?: number;
  /** Tolerated clock difference between signer and verifier. Default 30 000. */
  clockSkewMs?: number;
  /** If set, envelope.audience must equal this exactly. */
  audience?: string;
  /** If set, the envelope must be signed by this address. */
  address?: string;
  /** If set, each (address, nonce) is accepted only once. */
  nonceStore?: NonceStore;
}

/** Fresh random nonce: 16 bytes, base64url (22 chars). */
export function createNonce(): string {
  return bytesToBase64url(randomBytes(16));
}

/** Build (but do not sign) an envelope. */
export function createEnvelope(payload: string, options: CreateEnvelopeOptions = {}): Envelope {
  if (typeof payload !== 'string') {
    throw new TypeError('payload must be a string (use JSON.stringify for objects)');
  }
  const ttl = options.ttlMs ?? DEFAULT_ENVELOPE_TTL_MS;
  if (!Number.isInteger(ttl) || ttl <= 0 || ttl > MAX_ENVELOPE_TTL_MS) {
    throw new RangeError(`ttlMs must be an integer in 1..${MAX_ENVELOPE_TTL_MS}`);
  }
  const timestamp = Math.floor(options.now ?? Date.now());
  const envelope: Envelope = {
    v: ENVELOPE_VERSION,
    payload,
    nonce: options.nonce ?? createNonce(),
    timestamp,
    expiresAt: timestamp + ttl,
  };
  if (options.audience !== undefined) envelope.audience = options.audience;
  const problem = checkShape(envelope);
  if (problem) throw new TypeError(`Invalid envelope: ${problem}`);
  return envelope;
}

/**
 * The exact string that is signed. Fixed key order, no whitespace, so every
 * implementation produces identical bytes:
 *   {"v":1,"audience":…,"nonce":…,"timestamp":…,"expiresAt":…,"payload":…}
 * ("audience" is omitted when absent.)
 */
export function canonicalizeEnvelope(e: Envelope): string {
  const ordered: Record<string, unknown> = { v: e.v };
  if (e.audience !== undefined) ordered.audience = e.audience;
  ordered.nonce = e.nonce;
  ordered.timestamp = e.timestamp;
  ordered.expiresAt = e.expiresAt;
  ordered.payload = e.payload;
  return JSON.stringify(ordered);
}

/** Create and sign an envelope in one step. */
export async function signEnvelope(
  signer: PteriSigner | string | Uint8Array,
  payload: string,
  options: CreateEnvelopeOptions = {},
): Promise<SignedEnvelope> {
  const s = signer instanceof PteriSigner ? signer : await PteriSigner.fromPrivateKey(signer);
  const envelope = createEnvelope(payload, options);
  return {
    envelope,
    address: s.address,
    signature: await s.signEnvelopeBytes(canonicalizeEnvelope(envelope)),
  };
}

/**
 * Verify a signed envelope: shape, version, TTL, time window, audience,
 * signer, signature and (optionally) nonce uniqueness. Never throws.
 */
export async function verifyEnvelope(
  signed: unknown,
  options: VerifyEnvelopeOptions = {},
): Promise<VerifyEnvelopeResult> {
  const fail = (reason: EnvelopeErrorCode, signer: string | null = null): VerifyEnvelopeResult => ({
    valid: false,
    reason,
    signer,
  });

  if (!isObject(signed) || !isObject(signed.envelope)) return fail('MALFORMED');
  const { address, signature } = signed;
  if (typeof address !== 'string' || typeof signature !== 'string') return fail('MALFORMED');
  const signer = await signerAddress(signature).catch(() => null);
  if (!signer || !isAddress(address.toLowerCase())) return fail('MALFORMED', signer);

  const e = signed.envelope as unknown as Envelope;
  if (e.v !== ENVELOPE_VERSION) return fail('UNSUPPORTED_VERSION', signer);
  if (checkShape(e)) return fail('MALFORMED', signer);

  const now = options.now ?? Date.now();
  const skew = options.clockSkewMs ?? DEFAULT_CLOCK_SKEW_MS;
  const maxTtl = Math.min(options.maxTtlMs ?? MAX_ENVELOPE_TTL_MS, MAX_ENVELOPE_TTL_MS);
  if (e.expiresAt - e.timestamp > maxTtl) return fail('TTL_TOO_LONG', signer);
  if (e.timestamp > now + skew) return fail('NOT_YET_VALID', signer);
  if (now - skew >= e.expiresAt) return fail('EXPIRED', signer);
  if (options.audience !== undefined && e.audience !== options.audience) {
    return fail('AUDIENCE_MISMATCH', signer);
  }
  if (options.address !== undefined && options.address.toLowerCase() !== address.toLowerCase()) {
    return fail('ADDRESS_MISMATCH', signer);
  }

  const ok = await verifyWithPrefix(ENVELOPE_PREFIX, address, canonicalizeEnvelope(e), signature);
  if (!ok) return fail('BAD_SIGNATURE', signer);

  // Only record nonces of authentic envelopes, so forgeries cannot fill the store.
  if (options.nonceStore) {
    try {
      const fresh = await options.nonceStore.checkAndSet(`${signer}:${e.nonce}`, e.expiresAt + skew, now);
      if (!fresh) return fail('REPLAYED', signer);
    } catch {
      return fail('NONCE_STORE_ERROR', signer);
    }
  }

  const envelope: Envelope = {
    v: e.v,
    payload: e.payload,
    nonce: e.nonce,
    timestamp: e.timestamp,
    expiresAt: e.expiresAt,
    ...(e.audience !== undefined ? { audience: e.audience } : {}),
  };
  return { valid: true, envelope, signer };
}

/**
 * In-memory NonceStore for a single process. Entries are dropped once expired,
 * so memory is bounded by (requests per 300 s). When full it fails closed
 * (verification returns NONCE_STORE_ERROR) rather than forgetting nonces.
 * For several server instances, use a shared store such as Redis.
 */
export class MemoryNonceStore implements NonceStore {
  private readonly seen = new Map<string, number>();
  private lastSweep = 0;

  constructor(private readonly maxEntries = 100_000) {}

  get size(): number {
    return this.seen.size;
  }

  checkAndSet(key: string, expiresAt: number, now: number): boolean {
    if (now - this.lastSweep >= 1_000 || this.seen.size >= this.maxEntries) this.sweep(now);
    const existing = this.seen.get(key);
    if (existing !== undefined && existing > now) return false;
    if (this.seen.size >= this.maxEntries) throw new Error('Nonce store is full');
    this.seen.set(key, expiresAt);
    return true;
  }

  private sweep(now: number): void {
    this.lastSweep = now;
    for (const [k, exp] of this.seen) if (exp <= now) this.seen.delete(k);
  }
}

// ── helpers ────────────────────────────────────────────────

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Returns a description of the first problem, or null if the envelope is well formed. */
function checkShape(e: Envelope): string | null {
  const allowed = new Set(['v', 'payload', 'nonce', 'timestamp', 'expiresAt', 'audience']);
  for (const k of Object.keys(e)) if (!allowed.has(k)) return `unknown field "${k}"`;
  if (typeof e.payload !== 'string') return 'payload must be a string';
  if (typeof e.nonce !== 'string' || !NONCE_RE.test(e.nonce)) return 'nonce must be 16-128 base64url chars';
  if (!Number.isSafeInteger(e.timestamp) || e.timestamp < 0) return 'timestamp must be a non-negative integer (ms)';
  if (!Number.isSafeInteger(e.expiresAt) || e.expiresAt <= e.timestamp) return 'expiresAt must be an integer after timestamp';
  if (e.audience !== undefined && (typeof e.audience !== 'string' || e.audience.length === 0 || e.audience.length > MAX_AUDIENCE)) {
    return `audience must be a non-empty string up to ${MAX_AUDIENCE} chars`;
  }
  return null;
}
