/**
 * BIP39 seed phrases: entropy <-> words, and words (+ passphrase) -> 64-byte seed.
 * https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
 */
import { bytesToBits, bytesToHex, utf8 } from './encoding.js';
import { pbkdf2Sha512, randomBytes, sha256 } from './webcrypto.js';
import { ENGLISH_WORDLIST, WORDLIST_SHA256 } from './wordlist.js';

const WORD_INDEX = new Map(ENGLISH_WORDLIST.map((w, i) => [w, i]));
let wordlistCheck: Promise<void> | undefined;

/** Fail fast if the vendored wordlist was ever edited. Runs once per process. */
function checkWordlist(): Promise<void> {
  wordlistCheck ??= sha256(utf8(ENGLISH_WORDLIST.join('\n') + '\n')).then((h) => {
    if (ENGLISH_WORDLIST.length !== 2048 || bytesToHex(h) !== WORDLIST_SHA256) {
      throw new Error('BIP39 wordlist integrity check failed');
    }
  });
  return wordlistCheck;
}

/** NFKD, trim, lower-case, single spaces. */
export function normalizeMnemonic(mnemonic: string): string {
  return mnemonic.normalize('NFKD').trim().toLowerCase().split(/\s+/).join(' ');
}

/** New random seed phrase. 24 words (256-bit) by default, or 12 (128-bit). */
export async function generateMnemonic(words: 12 | 24 = 24): Promise<string> {
  if (words !== 12 && words !== 24) throw new RangeError('words must be 12 or 24');
  return entropyToMnemonic(randomBytes(words === 12 ? 16 : 32));
}

/** BIP39: entropy (16, 20, 24, 28 or 32 bytes) -> words. */
export async function entropyToMnemonic(entropy: Uint8Array): Promise<string> {
  if (entropy.length < 16 || entropy.length > 32 || entropy.length % 4) {
    throw new RangeError('Entropy must be 16, 20, 24, 28 or 32 bytes');
  }
  await checkWordlist();
  const csBits = entropy.length / 4;
  const bits = bytesToBits(entropy) + bytesToBits(await sha256(entropy)).slice(0, csBits);
  const words: string[] = [];
  for (let i = 0; i < bits.length; i += 11) {
    words.push(ENGLISH_WORDLIST[parseInt(bits.slice(i, i + 11), 2)]);
  }
  return words.join(' ');
}

/** BIP39: words -> entropy. Returns null if a word is unknown or the checksum is wrong. */
export async function mnemonicToEntropy(mnemonic: string): Promise<Uint8Array | null> {
  await checkWordlist();
  const words = normalizeMnemonic(mnemonic).split(' ');
  if (![12, 15, 18, 21, 24].includes(words.length)) return null;
  let bits = '';
  for (const w of words) {
    const i = WORD_INDEX.get(w);
    if (i === undefined) return null;
    bits += i.toString(2).padStart(11, '0');
  }
  const csBits = words.length / 3;
  const entBits = bits.slice(0, bits.length - csBits);
  const entropy = new Uint8Array(entBits.length / 8);
  for (let i = 0; i < entropy.length; i++) {
    entropy[i] = parseInt(entBits.slice(i * 8, i * 8 + 8), 2);
  }
  const expected = bytesToBits(await sha256(entropy)).slice(0, csBits);
  return expected === bits.slice(-csBits) ? entropy : null;
}

/** True if every word is in the BIP39 English list and the checksum matches. */
export async function isValidMnemonic(mnemonic: string): Promise<boolean> {
  return (await mnemonicToEntropy(mnemonic)) !== null;
}

/**
 * BIP39: mnemonic + optional passphrase -> 64-byte seed (PBKDF2-HMAC-SHA512, 2048 rounds).
 * Does not validate the checksum, matching the spec; walletFromMnemonic() does.
 */
export async function mnemonicToSeed(mnemonic: string, passphrase = ''): Promise<Uint8Array> {
  return pbkdf2Sha512(
    utf8(normalizeMnemonic(mnemonic)),
    utf8('mnemonic' + passphrase.normalize('NFKD')),
    2048,
    64,
  );
}
