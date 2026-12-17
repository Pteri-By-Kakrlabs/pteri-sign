/**
 * Byte helpers that work in every runtime (no Buffer, no node: imports).
 */

const HEX_RE = /^[0-9a-fA-F]*$/;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

const encoder = new TextEncoder();

export function utf8(text: string): Uint8Array {
  return encoder.encode(text);
}

export function hexToBytes(hex: string, length?: number, name = 'value'): Uint8Array {
  if (
    typeof hex !== 'string' ||
    hex.length % 2 !== 0 ||
    !HEX_RE.test(hex) ||
    (length !== undefined && hex.length !== length * 2)
  ) {
    throw new TypeError(
      length !== undefined ? `${name} must be ${length} bytes of hex` : `${name} must be hex`,
    );
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function bytesToBase64url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Strict base64url decode. Returns null on any invalid input. Trailing "=" padding is tolerated. */
export function base64urlToBytes(text: string): Uint8Array | null {
  if (typeof text !== 'string') return null;
  const s = text.replace(/={1,2}$/, '');
  if (!B64URL_RE.test(s) || s.length % 4 === 1) return null;
  try {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function bytesToBits(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b.toString(2).padStart(8, '0');
  return s;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
