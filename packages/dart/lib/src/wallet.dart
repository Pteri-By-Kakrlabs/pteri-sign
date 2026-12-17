import 'dart:typed_data';

import 'bip39.dart';
import 'keys.dart';
import 'primitives.dart';
import 'slip10.dart';

/// Pteri's SLIP-0044 coin type, used in the path m/44'/7337'/account'/0'/index'.
/// Frozen permanently: changing it would change every derived address.
const pteriCoinType = 7337;

/// A wallet derived from a seed phrase.
class MnemonicWallet extends Wallet {
  /// Derivation path, e.g. m/44'/7337'/0'/0'/0'
  final String path;

  const MnemonicWallet({
    required super.privateKey,
    required super.publicKey,
    required super.address,
    required this.path,
  });

  @override
  bool operator ==(Object other) =>
      other is MnemonicWallet && super == other && other.path == path;

  @override
  int get hashCode => Object.hash(super.hashCode, path);
}

List<int> derivationPath({int account = 0, int index = 0}) =>
    [44, pteriCoinType, account, 0, index];

String formatPath(List<int> path) => "m/${path.map((i) => "$i'").join('/')}";

/// Derive a raw 32-byte private key from a seed phrase. Throws on an invalid phrase.
Future<({Uint8List privateKey, String path})> privateKeyFromMnemonic(
  String mnemonic, {
  String passphrase = '',
  int account = 0,
  int index = 0,
}) async {
  final m = normalizeMnemonic(mnemonic);
  if (await mnemonicToEntropy(m) == null) {
    throw ArgumentError('Invalid BIP39 mnemonic (bad word or checksum)');
  }
  final path = derivationPath(account: account, index: index);
  final seed = await mnemonicToSeed(m, passphrase: passphrase);
  final privateKey = await slip10DeriveEd25519(seed, path);
  seed.fillRange(0, seed.length, 0);
  return (privateKey: privateKey, path: formatPath(path));
}

/// Deterministically derive a wallet from a seed phrase (+ optional passphrase, account, index).
Future<MnemonicWallet> walletFromMnemonic(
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
  final w = await walletFromPrivateKey(d.privateKey);
  return MnemonicWallet(
    privateKey: w.privateKey,
    publicKey: w.publicKey,
    address: w.address,
    path: d.path,
  );
}

/// New wallet from fresh randomness, with no seed phrase. Run this on the user's device.
Future<Wallet> generateWallet() => walletFromPrivateKey(randomBytes(32));
