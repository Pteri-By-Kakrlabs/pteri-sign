import 'encoding.dart';
import 'keys.dart';
import 'primitives.dart';
import 'wallet.dart';

/// A signing identity. The private key stays inside the signer and is never
/// exposed by its API, so pass a signer around instead of private-key strings.
///
/// ```dart
/// final signer = await PteriSigner.fromMnemonic(phrase);
/// final sig = await signer.signMessage('I approve invoice #42');
/// ```
class PteriSigner {
  final KeyHandle _key;

  /// "pt" + 40 hex chars.
  final String address;

  /// Derivation path, if created from a seed phrase.
  final String? path;

  PteriSigner._(this._key, this.address, this.path);

  /// Hex-encoded 32-byte public key.
  String get publicKey => bytesToHex(_key.publicKey);

  /// From a 32-byte private key (hex or bytes).
  static Future<PteriSigner> fromPrivateKey(Object privateKey,
      {String? path}) async {
    final priv = privateKeyBytes(privateKey);
    try {
      final k = await KeyHandle.import(priv);
      return PteriSigner._(k, await addressFromPublicKey(k.publicKey), path);
    } finally {
      priv.fillRange(0, priv.length, 0);
    }
  }

  static Future<PteriSigner> fromMnemonic(
    String mnemonic, {
    String passphrase = '',
    int account = 0,
    int index = 0,
  }) async {
    final d = await privateKeyFromMnemonic(
      mnemonic,
      passphrase: passphrase,
      account: account,
      index: index,
    );
    // fromPrivateKey zeroes its own copy; zero the derived key too.
    try {
      return await fromPrivateKey(d.privateKey, path: d.path);
    } finally {
      d.privateKey.fillRange(0, d.privateKey.length, 0);
    }
  }

  /// A throwaway signer with a fresh random key.
  static Future<PteriSigner> generate() => fromPrivateKey(randomBytes(32));

  /// Sign a plain message (String or bytes). Same output as [signMessage].
  Future<String> signMessage(Object message) =>
      _key.sign(messagePrefix, message);

  /// Internal: used by signEnvelope().
  Future<String> signCanonicalEnvelope(String canonical) =>
      _key.sign(envelopePrefix, canonical);

  Map<String, Object?> toJson() =>
      {'address': address, 'publicKey': publicKey, 'path': path};

  @override
  String toString() => 'PteriSigner($address)';
}
