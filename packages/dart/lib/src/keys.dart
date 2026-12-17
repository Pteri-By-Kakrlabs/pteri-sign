// Ed25519 keys, addresses and the Pteri signature format.
//
//   address   = "pt" + hex(SHA-256(publicKey))[0..40]
//   digest    = SHA-256(utf8(prefix) || message bytes)
//   signature = base64url(publicKey[32] || Ed25519(privateKey, digest)[64])
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'encoding.dart';
import 'primitives.dart';

/// Domain separation for plain messages, like "Litecoin Signed Message:\n".
const messagePrefix = 'Pteri Signed Message:\n';

/// Domain separation for envelopes. A plain message signature is never a valid envelope signature.
const envelopePrefix = 'Pteri Signed Envelope:\n';
const addressPrefix = 'pt';
const signatureBytes = 96;

final _addressRe = RegExp(r'^pt[0-9a-f]{40}$');
final _ed25519 = Ed25519();

/// A key pair without a seed phrase.
class Wallet {
  /// Hex, 32 bytes. Keep secret.
  final String privateKey;

  /// Hex, 32 bytes.
  final String publicKey;

  /// "pt" + 40 hex chars.
  final String address;

  const Wallet({
    required this.privateKey,
    required this.publicKey,
    required this.address,
  });

  @override
  bool operator ==(Object other) =>
      other is Wallet &&
      other.privateKey == privateKey &&
      other.publicKey == publicKey &&
      other.address == address;

  @override
  int get hashCode => Object.hash(privateKey, publicKey, address);

  @override
  String toString() => 'Wallet($address)';
}

/// A signature split into its embedded public key and raw Ed25519 signature.
class ParsedSignature {
  final Uint8List publicKey;
  final Uint8List signature;
  const ParsedSignature(this.publicKey, this.signature);
}

bool isAddress(Object? value) => value is String && _addressRe.hasMatch(value);

/// Address = "pt" + first 20 bytes of SHA-256(publicKey), hex.
/// [publicKey] is a hex string or 32 bytes.
Future<String> addressFromPublicKey(Object publicKey) async {
  final pub = publicKey is String
      ? hexToBytes(publicKey, length: 32, name: 'publicKey')
      : publicKey is List<int>
          ? publicKey
          : throw ArgumentError('publicKey must be hex or bytes');
  if (pub.length != 32) throw ArgumentError('publicKey must be 32 bytes');
  return addressPrefix + bytesToHex(await sha256(pub)).substring(0, 40);
}

/// Private key from a hex string or 32 bytes.
Uint8List privateKeyBytes(Object privateKey) {
  if (privateKey is String) {
    return hexToBytes(privateKey, length: 32, name: 'privateKey');
  }
  if (privateKey is List<int> && privateKey.length == 32) {
    return Uint8List.fromList(privateKey);
  }
  throw ArgumentError('privateKey must be 32 bytes');
}

Uint8List messageBytes(Object message) {
  if (message is String) return utf8Bytes(message);
  if (message is List<int>) return Uint8List.fromList(message);
  throw ArgumentError('message must be a String or List<int>');
}

/// Internal: an imported signing key.
class KeyHandle {
  final SimpleKeyPair keyPair;
  final Uint8List publicKey;
  KeyHandle._(this.keyPair, this.publicKey);

  static Future<KeyHandle> import(Uint8List privateKey) async {
    // Copy: callers may zero their buffer afterwards.
    final kp = await _ed25519.newKeyPairFromSeed(Uint8List.fromList(privateKey));
    final pub = await kp.extractPublicKey();
    return KeyHandle._(kp, Uint8List.fromList(pub.bytes));
  }

  Future<String> sign(String prefix, Object message) async {
    final digest =
        await sha256(concatBytes([utf8Bytes(prefix), messageBytes(message)]));
    final sig = await _ed25519.sign(digest, keyPair: keyPair);
    return bytesToBase64url(concatBytes([publicKey, sig.bytes]));
  }
}

/// Split a Pteri signature. Null if malformed.
ParsedSignature? parseSignature(String signature) {
  final bytes = base64urlToBytes(signature);
  if (bytes == null || bytes.length != signatureBytes) return null;
  return ParsedSignature(
    Uint8List.fromList(bytes.sublist(0, 32)),
    Uint8List.fromList(bytes.sublist(32)),
  );
}

/// Verify under a given prefix. Never throws.
Future<bool> verifyWithPrefix(
  String prefix,
  Object? address,
  Object? message,
  Object? signature,
) async {
  try {
    if (address is! String || signature is! String || message == null) {
      return false;
    }
    final parsed = parseSignature(signature);
    if (parsed == null) return false;
    if (await addressFromPublicKey(parsed.publicKey) != address.toLowerCase()) {
      return false;
    }
    final digest =
        await sha256(concatBytes([utf8Bytes(prefix), messageBytes(message)]));
    return await _ed25519.verify(
      digest,
      signature: Signature(
        parsed.signature,
        publicKey: SimplePublicKey(parsed.publicKey, type: KeyPairType.ed25519),
      ),
    );
  } catch (_) {
    return false;
  }
}

/// Rebuild a wallet (public key + address) from a 32-byte private key (hex or bytes).
Future<Wallet> walletFromPrivateKey(Object privateKey) async {
  final priv = privateKeyBytes(privateKey);
  final k = await KeyHandle.import(priv);
  return Wallet(
    privateKey: bytesToHex(priv),
    publicKey: bytesToHex(k.publicKey),
    address: await addressFromPublicKey(k.publicKey),
  );
}

/// Sign a message (String or bytes). Returns a 128-char base64url signature that embeds the public key.
Future<String> signMessage(Object privateKey, Object message) async =>
    (await KeyHandle.import(privateKeyBytes(privateKey)))
        .sign(messagePrefix, message);

/// Verify a message against an address (Litecoin `verifymessage` style). Never throws.
Future<bool> verifyMessage(
        Object? address, Object? message, Object? signature) =>
    verifyWithPrefix(messagePrefix, address, message, signature);

/// Address of the key embedded in a signature, without verifying it. Null if malformed.
Future<String?> signerAddress(String signature) async {
  final parsed = parseSignature(signature);
  return parsed == null ? null : addressFromPublicKey(parsed.publicKey);
}
