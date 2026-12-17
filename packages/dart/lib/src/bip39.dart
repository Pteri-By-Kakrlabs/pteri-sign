// BIP39 seed phrases: entropy <-> words, and words (+ passphrase) -> 64-byte seed.
// https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
import 'dart:typed_data';

import 'package:unorm_dart/unorm_dart.dart' as unorm;

import 'encoding.dart';
import 'primitives.dart';
import 'wordlist.dart';

final Map<String, int> _wordIndex = {
  for (var i = 0; i < englishWordlist.length; i++) englishWordlist[i]: i,
};
Future<void>? _wordlistCheck;

/// Fail fast if the vendored wordlist was ever edited. Runs once per isolate.
Future<void> _checkWordlist() => _wordlistCheck ??= () async {
      final h = await sha256(utf8Bytes('${englishWordlist.join('\n')}\n'));
      if (englishWordlist.length != 2048 || bytesToHex(h) != wordlistSha256) {
        throw StateError('BIP39 wordlist integrity check failed');
      }
    }();

/// NFKD, trim, lower-case, single spaces.
String normalizeMnemonic(String mnemonic) => unorm
    .nfkd(mnemonic)
    .trim()
    .toLowerCase()
    .split(RegExp(r'\s+'))
    .join(' ');

/// New random seed phrase: 24 words (256-bit) by default, or 12 (128-bit).
Future<String> generateMnemonic({int words = 24}) {
  if (words != 12 && words != 24) {
    throw ArgumentError.value(words, 'words', 'must be 12 or 24');
  }
  return entropyToMnemonic(randomBytes(words == 12 ? 16 : 32));
}

/// BIP39: entropy (16, 20, 24, 28 or 32 bytes) -> words.
Future<String> entropyToMnemonic(List<int> entropy) async {
  if (entropy.length < 16 || entropy.length > 32 || entropy.length % 4 != 0) {
    throw ArgumentError('Entropy must be 16, 20, 24, 28 or 32 bytes');
  }
  await _checkWordlist();
  final csBits = entropy.length ~/ 4;
  final bits = bytesToBits(entropy) +
      bytesToBits(await sha256(entropy)).substring(0, csBits);
  final words = <String>[];
  for (var i = 0; i < bits.length; i += 11) {
    words.add(englishWordlist[int.parse(bits.substring(i, i + 11), radix: 2)]);
  }
  return words.join(' ');
}

/// BIP39: words -> entropy. Null if a word is unknown or the checksum is wrong.
Future<Uint8List?> mnemonicToEntropy(String mnemonic) async {
  await _checkWordlist();
  final words = normalizeMnemonic(mnemonic).split(' ');
  if (![12, 15, 18, 21, 24].contains(words.length)) return null;
  final bits = StringBuffer();
  for (final w in words) {
    final i = _wordIndex[w];
    if (i == null) return null;
    bits.write(i.toRadixString(2).padLeft(11, '0'));
  }
  final all = bits.toString();
  final csBits = words.length ~/ 3;
  final entBits = all.substring(0, all.length - csBits);
  final entropy = Uint8List(entBits.length ~/ 8);
  for (var i = 0; i < entropy.length; i++) {
    entropy[i] = int.parse(entBits.substring(i * 8, i * 8 + 8), radix: 2);
  }
  final expected = bytesToBits(await sha256(entropy)).substring(0, csBits);
  return expected == all.substring(all.length - csBits) ? entropy : null;
}

/// True if every word is in the BIP39 English list and the checksum matches.
Future<bool> isValidMnemonic(String mnemonic) async =>
    await mnemonicToEntropy(mnemonic) != null;

/// BIP39: mnemonic + optional passphrase -> 64-byte seed
/// (PBKDF2-HMAC-SHA512, 2048 rounds). Does not check the checksum.
Future<Uint8List> mnemonicToSeed(String mnemonic, {String passphrase = ''}) =>
    pbkdf2Sha512(
      utf8Bytes(normalizeMnemonic(mnemonic)),
      utf8Bytes('mnemonic${unorm.nfkd(passphrase)}'),
      2048,
      64,
    );
