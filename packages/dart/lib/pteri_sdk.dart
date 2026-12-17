/// Local-first Ed25519 message signing, verification and replay-protected
/// envelopes for humans and AI agents. Pure Dart: works in Flutter on iOS,
/// Android, web and desktop, and on the Dart VM.
///
/// Byte-compatible with `@pteri/sdk` (JavaScript) and `Pteri.Sdk` (.NET).
/// The format is specified in docs/SPEC.md.
library;

export 'src/bip39.dart'
    show
        entropyToMnemonic,
        generateMnemonic,
        isValidMnemonic,
        mnemonicToEntropy,
        mnemonicToSeed,
        normalizeMnemonic;
export 'src/encoding.dart'
    show base64urlToBytes, bytesToBase64url, bytesToHex, hexToBytes;
export 'src/envelope.dart'
    show
        Envelope,
        EnvelopeError,
        MemoryNonceStore,
        NonceStore,
        SignedEnvelope,
        VerifyEnvelopeResult,
        canonicalizeEnvelope,
        createEnvelope,
        createNonce,
        defaultClockSkew,
        defaultEnvelopeTtl,
        envelopeVersion,
        maxEnvelopeTtl,
        signEnvelope,
        verifyEnvelope;
export 'src/keys.dart'
    show
        ParsedSignature,
        Wallet,
        addressFromPublicKey,
        addressPrefix,
        envelopePrefix,
        isAddress,
        messagePrefix,
        parseSignature,
        signatureBytes,
        signMessage,
        signerAddress,
        verifyMessage,
        walletFromPrivateKey;
export 'src/signer.dart' show PteriSigner;
export 'src/slip10.dart' show slip10DeriveEd25519;
export 'src/wallet.dart'
    show
        MnemonicWallet,
        derivationPath,
        formatPath,
        generateWallet,
        pteriCoinType,
        walletFromMnemonic;
