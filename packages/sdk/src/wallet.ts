import { mnemonicToEntropy, mnemonicToSeed, normalizeMnemonic } from './bip39.js';
import { walletFromPrivateKey, type Wallet } from './keys.js';
import { slip10DeriveEd25519 } from './slip10.js';
import { randomBytes } from './webcrypto.js';

/**
 * Pteri's SLIP-0044 coin type, used in the derivation path m/44'/7337'/account'/0'/index'.
 * Frozen permanently (FR-01): changing it would change every derived address.
 */
export const PTERI_COIN_TYPE = 7337;

export interface MnemonicWallet extends Wallet {
  /** Derivation path, e.g. m/44'/7337'/0'/0'/0' */
  path: string;
}

export interface DerivationOptions {
  /** BIP39 passphrase ("25th word"). A different passphrase gives a completely different wallet. */
  passphrase?: string;
  /** Hardened account index. Default 0. */
  account?: number;
  /** Hardened address index. Default 0. */
  index?: number;
}

export function derivationPath(account = 0, index = 0): number[] {
  return [44, PTERI_COIN_TYPE, account, 0, index];
}

export function formatPath(path: readonly number[]): string {
  return 'm/' + path.map((i) => `${i}'`).join('/');
}

/** Derive a raw 32-byte private key from a seed phrase. Throws on an invalid phrase. */
export async function privateKeyFromMnemonic(
  mnemonic: string,
  options: DerivationOptions = {},
): Promise<{ privateKey: Uint8Array; path: string }> {
  const m = normalizeMnemonic(mnemonic);
  if ((await mnemonicToEntropy(m)) === null) {
    throw new Error('Invalid BIP39 mnemonic (bad word or checksum)');
  }
  const path = derivationPath(options.account ?? 0, options.index ?? 0);
  const seed = await mnemonicToSeed(m, options.passphrase ?? '');
  const privateKey = await slip10DeriveEd25519(seed, path);
  seed.fill(0);
  return { privateKey, path: formatPath(path) };
}

/** Deterministically derive a wallet from a seed phrase (+ optional passphrase, account, index). */
export async function walletFromMnemonic(
  mnemonic: string,
  options: DerivationOptions = {},
): Promise<MnemonicWallet> {
  const { privateKey, path } = await privateKeyFromMnemonic(mnemonic, options);
  return { ...(await walletFromPrivateKey(privateKey)), path };
}

/** New wallet from fresh randomness, with no seed phrase. Run this on the user's device. */
export async function generateWallet(): Promise<Wallet> {
  return walletFromPrivateKey(randomBytes(32));
}
