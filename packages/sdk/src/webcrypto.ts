/**
 * Thin wrappers over the WebCrypto API (globalThis.crypto), available in
 * Node 20+, Deno, Bun, Cloudflare Workers and all modern browsers.
 */

function webcrypto(): Crypto {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c?.subtle || typeof c.getRandomValues !== 'function') {
    throw new Error(
      '@pteri/sdk needs WebCrypto (globalThis.crypto.subtle). ' +
        'Use Node 20+, Deno, Bun, Cloudflare Workers or a modern browser in a secure context (HTTPS).',
    );
  }
  return c;
}

/** WebCrypto typings want ArrayBuffer-backed views; our Uint8Arrays always are. */
const bs = (b: Uint8Array) => b as Uint8Array<ArrayBuffer>;

export function subtle(): SubtleCrypto {
  return webcrypto().subtle;
}

export function randomBytes(length: number): Uint8Array {
  return webcrypto().getRandomValues(new Uint8Array(length));
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle().digest('SHA-256', bs(data)));
}

export async function hmacSha512(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await subtle().importKey('raw', bs(key), { name: 'HMAC', hash: 'SHA-512' }, false, ['sign']);
  return new Uint8Array(await subtle().sign('HMAC', k, bs(data)));
}

export async function pbkdf2Sha512(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  length: number,
): Promise<Uint8Array> {
  const k = await subtle().importKey('raw', bs(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle().deriveBits(
    { name: 'PBKDF2', hash: 'SHA-512', salt: bs(salt), iterations },
    k,
    length * 8,
  );
  return new Uint8Array(bits);
}

export { bs };
