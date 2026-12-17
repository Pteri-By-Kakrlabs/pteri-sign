/**
 * Ed25519 keys, addresses and the Pteri signature format, on WebCrypto.
 *
 *   address   = "pt" + hex(SHA-256(publicKey))[0..40]
 *   digest    = SHA-256(utf8(prefix) || message bytes)
 *   signature = base64url(publicKey[32] || Ed25519(privateKey, digest)[64])
 *
 * Ed25519 cannot recover a public key from a signature, so it is embedded.
 */
import {
  base64urlToBytes,
  bytesToBase64url,
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8,
} from './encoding.js';
import { bs, sha256, subtle } from './webcrypto.js';

/** Domain separation for plain messages, like "Litecoin Signed Message:\n". */
export const MESSAGE_PREFIX = 'Pteri Signed Message:\n';
/** Domain separation for replay-protected envelopes. A plain message signature can never be an envelope signature. */
export const ENVELOPE_PREFIX = 'Pteri Signed Envelope:\n';
export const ADDRESS_PREFIX = 'pt';
export const SIGNATURE_BYTES = 96;

const ADDRESS_RE = /^pt[0-9a-f]{40}$/;
// DER header that wraps a raw 32-byte Ed25519 private key as PKCS#8.
const PKCS8_PREFIX = hexToBytes('302e020100300506032b657004220420');
const ED25519 = { name: 'Ed25519' } as const;

export type Bytes = Uint8Array;
export type MessageInput = string | Uint8Array;

export interface Wallet {
  /** Hex, 32 bytes. Keep secret. */
  privateKey: string;
  /** Hex, 32 bytes. */
  publicKey: string;
  /** "pt" + 40 hex chars. */
  address: string;
}

export interface ParsedSignature {
  publicKey: Uint8Array;
  signature: Uint8Array;
}

export function isAddress(value: unknown): value is string {
  return typeof value === 'string' && ADDRESS_RE.test(value);
}

/** Address = "pt" + first 20 bytes of SHA-256(publicKey), hex. */
export async function addressFromPublicKey(publicKey: string | Uint8Array): Promise<string> {
  const pub = typeof publicKey === 'string' ? hexToBytes(publicKey, 32, 'publicKey') : publicKey;
  if (pub.length !== 32) throw new TypeError('publicKey must be 32 bytes');
  return ADDRESS_PREFIX + bytesToHex(await sha256(pub)).slice(0, 40);
}

export function toPrivateKeyBytes(privateKey: string | Uint8Array): Uint8Array {
  if (typeof privateKey === 'string') return hexToBytes(privateKey, 32, 'privateKey');
  if (!(privateKey instanceof Uint8Array) || privateKey.length !== 32) {
    throw new TypeError('privateKey must be 32 bytes');
  }
  return privateKey;
}

/** Import a raw 32-byte Ed25519 private key. Returns the signing key and the raw public key. */
export async function importPrivateKey(
  privateKey: Uint8Array,
  extractable = false,
): Promise<{ key: CryptoKey; publicKey: Uint8Array }> {
  const pkcs8 = concatBytes(PKCS8_PREFIX, privateKey);
  // WebCrypto cannot derive a public key directly, so import once as extractable,
  // read the public half from the JWK, then (by default) re-import non-extractable.
  const tmp = await subtle().importKey('pkcs8', bs(pkcs8), ED25519, true, ['sign']);
  const jwk = await subtle().exportKey('jwk', tmp);
  const publicKey = jwk.x ? base64urlToBytes(jwk.x) : null;
  if (!publicKey || publicKey.length !== 32) throw new Error('Could not derive Ed25519 public key');
  const key = extractable ? tmp : await subtle().importKey('pkcs8', bs(pkcs8), ED25519, false, ['sign']);
  pkcs8.fill(0);
  return { key, publicKey };
}

export async function messageDigest(prefix: string, message: MessageInput): Promise<Uint8Array> {
  const body = typeof message === 'string' ? utf8(message) : message;
  if (!(body instanceof Uint8Array)) throw new TypeError('message must be a string or Uint8Array');
  return sha256(concatBytes(utf8(prefix), body));
}

/** Sign with an already-imported key. Used by signMessage() and PteriSigner. */
export async function signWithKey(
  key: CryptoKey,
  publicKey: Uint8Array,
  prefix: string,
  message: MessageInput,
): Promise<string> {
  const sig = new Uint8Array(await subtle().sign(ED25519, key, bs(await messageDigest(prefix, message))));
  return bytesToBase64url(concatBytes(publicKey, sig));
}

/** Split a Pteri signature into its embedded public key and raw Ed25519 signature. Null if malformed. */
export function parseSignature(signature: string): ParsedSignature | null {
  const bytes = base64urlToBytes(signature);
  if (!bytes || bytes.length !== SIGNATURE_BYTES) return null;
  return { publicKey: bytes.slice(0, 32), signature: bytes.slice(32) };
}

/** Verify under a given prefix. Never throws. */
export async function verifyWithPrefix(
  prefix: string,
  address: string,
  message: MessageInput,
  signature: string,
): Promise<boolean> {
  try {
    if (typeof address !== 'string') return false;
    const parsed = parseSignature(signature);
    if (!parsed) return false;
    if ((await addressFromPublicKey(parsed.publicKey)) !== address.toLowerCase()) return false;
    const key = await subtle().importKey('raw', bs(parsed.publicKey), ED25519, false, ['verify']);
    return await subtle().verify(ED25519, key, bs(parsed.signature), bs(await messageDigest(prefix, message)));
  } catch {
    return false;
  }
}

// ── public API ─────────────────────────────────────────────

/** Rebuild a wallet (public key + address) from a 32-byte private key. */
export async function walletFromPrivateKey(privateKey: string | Uint8Array): Promise<Wallet> {
  const priv = toPrivateKeyBytes(privateKey);
  const { publicKey } = await importPrivateKey(priv);
  return {
    privateKey: bytesToHex(priv),
    publicKey: bytesToHex(publicKey),
    address: await addressFromPublicKey(publicKey),
  };
}

/** Sign a message. Returns a base64url signature (96 bytes) that embeds the public key. */
export async function signMessage(privateKey: string | Uint8Array, message: MessageInput): Promise<string> {
  const { key, publicKey } = await importPrivateKey(toPrivateKeyBytes(privateKey));
  return signWithKey(key, publicKey, MESSAGE_PREFIX, message);
}

/**
 * Verify a message against an address (Litecoin `verifymessage` style).
 * Resolves false (never rejects) for any invalid input.
 */
export function verifyMessage(address: string, message: MessageInput, signature: string): Promise<boolean> {
  return verifyWithPrefix(MESSAGE_PREFIX, address, message, signature);
}

/** Address of the key embedded in a signature, without verifying it. Null if malformed. */
export async function signerAddress(signature: string): Promise<string | null> {
  const parsed = parseSignature(signature);
  return parsed ? addressFromPublicKey(parsed.publicKey) : null;
}
