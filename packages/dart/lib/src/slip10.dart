// SLIP-0010 key derivation for Ed25519 (hardened-only, as the spec requires).
// https://github.com/satoshilabs/slips/blob/master/slip-0010.md
import 'dart:typed_data';

import 'encoding.dart';
import 'primitives.dart';

const _hardened = 0x80000000;

/// Derive a 32-byte Ed25519 private key from [seed] along [path].
/// Every index is hardened automatically.
Future<Uint8List> slip10DeriveEd25519(List<int> seed, List<int> path) async {
  var i = await hmacSha512(utf8Bytes('ed25519 seed'), seed);
  var key = Uint8List.sublistView(i, 0, 32);
  var chain = Uint8List.sublistView(i, 32);
  for (final index in path) {
    if (index < 0 || index >= _hardened) {
      throw RangeError('Invalid path index: $index');
    }
    final idx = ByteData(4)..setUint32(0, index + _hardened);
    i = await hmacSha512(
      chain,
      concatBytes([
        [0],
        key,
        idx.buffer.asUint8List(),
      ]),
    );
    key = Uint8List.sublistView(i, 0, 32);
    chain = Uint8List.sublistView(i, 32);
  }
  return Uint8List.fromList(key);
}
