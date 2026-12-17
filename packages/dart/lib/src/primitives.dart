import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

final _sha256 = Sha256();
final _random = Random.secure();

/// Cryptographically secure random bytes.
Uint8List randomBytes(int length) {
  final out = Uint8List(length);
  for (var i = 0; i < length; i++) {
    out[i] = _random.nextInt(256);
  }
  return out;
}

Future<Uint8List> sha256(List<int> data) async =>
    Uint8List.fromList((await _sha256.hash(data)).bytes);

Future<Uint8List> hmacSha512(List<int> key, List<int> data) async {
  final mac = await Hmac.sha512().calculateMac(data, secretKey: SecretKey(key));
  return Uint8List.fromList(mac.bytes);
}

Future<Uint8List> pbkdf2Sha512(
  List<int> password,
  List<int> salt,
  int iterations,
  int length,
) async {
  final pbkdf2 = Pbkdf2(
    macAlgorithm: Hmac.sha512(),
    iterations: iterations,
    bits: length * 8,
  );
  final key =
      await pbkdf2.deriveKey(secretKey: SecretKey(password), nonce: salt);
  return Uint8List.fromList(await key.extractBytes());
}
