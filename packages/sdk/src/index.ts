/**
 * @pteri/sdk — local-first Ed25519 message attestation for humans and AI agents.
 *
 * Zero dependencies. Runs anywhere WebCrypto does: Node 20+, Deno, Bun,
 * Cloudflare Workers and modern browsers. All crypto operations are async.
 */
export {
  entropyToMnemonic,
  generateMnemonic,
  isValidMnemonic,
  mnemonicToEntropy,
  mnemonicToSeed,
  normalizeMnemonic,
} from './bip39.js';
export { slip10DeriveEd25519 } from './slip10.js';
export {
  ADDRESS_PREFIX,
  addressFromPublicKey,
  ENVELOPE_PREFIX,
  isAddress,
  MESSAGE_PREFIX,
  parseSignature,
  SIGNATURE_BYTES,
  signerAddress,
  signMessage,
  verifyMessage,
  walletFromPrivateKey,
  type MessageInput,
  type ParsedSignature,
  type Wallet,
} from './keys.js';
export {
  derivationPath,
  formatPath,
  generateWallet,
  PTERI_COIN_TYPE,
  walletFromMnemonic,
  type DerivationOptions,
  type MnemonicWallet,
} from './wallet.js';
export { PteriSigner } from './signer.js';
export {
  canonicalizeEnvelope,
  createEnvelope,
  createNonce,
  DEFAULT_CLOCK_SKEW_MS,
  DEFAULT_ENVELOPE_TTL_MS,
  ENVELOPE_VERSION,
  MAX_ENVELOPE_TTL_MS,
  MemoryNonceStore,
  signEnvelope,
  verifyEnvelope,
  type CreateEnvelopeOptions,
  type Envelope,
  type EnvelopeErrorCode,
  type NonceStore,
  type SignedEnvelope,
  type VerifyEnvelopeOptions,
  type VerifyEnvelopeResult,
} from './envelope.js';
export {
  DEFAULT_APPROVAL_TTL_MS,
  MAX_APPROVAL_TTL_MS,
  PteriApprovalError,
  PteriApprovals,
  verifyApprovalProof,
  type ApprovalAnswer,
  type ApprovalErrorCode,
  type ApprovalProof,
  type AskOptions,
  type DeviceStore,
  type LinkedDevice,
  type PendingApproval,
  type PteriApprovalsOptions,
  type SignedText,
  type VerifyProofResult,
} from './approvals.js';
export { base64urlToBytes, bytesToBase64url, bytesToHex, hexToBytes } from './encoding.js';
