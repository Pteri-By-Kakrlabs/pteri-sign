/**
 * SLIP-0010 key derivation for Ed25519 (hardened-only, as the spec requires).
 * https://github.com/satoshilabs/slips/blob/master/slip-0010.md
 */
import { concatBytes, utf8 } from './encoding.js';
import { hmacSha512 } from './webcrypto.js';

const HARDENED = 0x80000000;

/** Derive a 32-byte Ed25519 private key from a seed along `path` (indices are hardened automatically). */
export async function slip10DeriveEd25519(seed: Uint8Array, path: readonly number[]): Promise<Uint8Array> {
  let I = await hmacSha512(utf8('ed25519 seed'), seed);
  let key = I.slice(0, 32);
  let chain = I.slice(32);
  for (const i of path) {
    if (!Number.isInteger(i) || i < 0 || i >= HARDENED) {
      throw new RangeError(`Invalid path index: ${i}`);
    }
    const idx = new Uint8Array(4);
    new DataView(idx.buffer).setUint32(0, (i | HARDENED) >>> 0);
    I = await hmacSha512(chain, concatBytes(new Uint8Array([0]), key, idx));
    key = I.slice(0, 32);
    chain = I.slice(32);
  }
  return key;
}
