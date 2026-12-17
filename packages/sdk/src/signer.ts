import { bytesToHex } from './encoding.js';
import {
  addressFromPublicKey,
  ENVELOPE_PREFIX,
  importPrivateKey,
  MESSAGE_PREFIX,
  signWithKey,
  toPrivateKeyBytes,
  type MessageInput,
} from './keys.js';
import { privateKeyFromMnemonic, type DerivationOptions } from './wallet.js';
import { randomBytes } from './webcrypto.js';

/**
 * A signing identity backed by a non-extractable WebCrypto key.
 *
 * Prefer this over passing private-key strings around: once created, the
 * private key cannot be read back out of the signer (not even by your own code).
 *
 *   const signer = await PteriSigner.fromMnemonic(process.env.PTERI_MNEMONIC!);
 *   const sig = await signer.signMessage('I approve invoice #42');
 */
export class PteriSigner {
  private constructor(
    private readonly key: CryptoKey,
    private readonly rawPublicKey: Uint8Array,
    /** "pt" + 40 hex chars. */
    readonly address: string,
    /** Derivation path, if created from a seed phrase. */
    readonly path?: string,
  ) {
    Object.freeze(this);
  }

  /** Hex-encoded 32-byte public key. */
  get publicKey(): string {
    return bytesToHex(this.rawPublicKey);
  }

  static async fromPrivateKey(privateKey: string | Uint8Array, path?: string): Promise<PteriSigner> {
    const { key, publicKey } = await importPrivateKey(toPrivateKeyBytes(privateKey));
    return new PteriSigner(key, publicKey, await addressFromPublicKey(publicKey), path);
  }

  static async fromMnemonic(mnemonic: string, options: DerivationOptions = {}): Promise<PteriSigner> {
    const { privateKey, path } = await privateKeyFromMnemonic(mnemonic, options);
    try {
      return await PteriSigner.fromPrivateKey(privateKey, path);
    } finally {
      privateKey.fill(0);
    }
  }

  /** A throwaway signer with a fresh random key (useful for tests and ephemeral agents). */
  static async generate(): Promise<PteriSigner> {
    const priv = randomBytes(32);
    try {
      return await PteriSigner.fromPrivateKey(priv);
    } finally {
      priv.fill(0);
    }
  }

  /** Sign a plain message. Same output as signMessage(privateKey, message). */
  signMessage(message: MessageInput): Promise<string> {
    return signWithKey(this.key, this.rawPublicKey, MESSAGE_PREFIX, message);
  }

  /** @internal Used by signEnvelope(). */
  signEnvelopeBytes(canonical: string): Promise<string> {
    return signWithKey(this.key, this.rawPublicKey, ENVELOPE_PREFIX, canonical);
  }

  toJSON() {
    return { address: this.address, publicKey: this.publicKey, path: this.path };
  }
}
