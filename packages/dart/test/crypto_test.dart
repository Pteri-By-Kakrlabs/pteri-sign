import 'dart:convert';

import 'package:pteri_sdk/pteri_sdk.dart';
import 'package:test/test.dart';

const phrase =
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

// Official BIP39 vectors (trezor/python-mnemonic), passphrase "TREZOR".
const bip39 = [
  ['00000000000000000000000000000000', phrase, 'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04'],
  ['7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f', 'legal winner thank year wave sausage worth useful legal winner thank yellow', '2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607'],
  ['ffffffffffffffffffffffffffffffff', 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong', 'ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069'],
  ['0000000000000000000000000000000000000000000000000000000000000000', 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art', 'bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8'],
  ['9e885d952ad362caeb4efe34a8e91bd2', 'ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic', '274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028'],
];

void main() {
  group('BIP39 official vectors', () {
    for (final v in bip39) {
      test(v[0], () async {
        expect(await entropyToMnemonic(hexToBytes(v[0])), v[1]);
        expect(await isValidMnemonic(v[1]), isTrue);
        expect(bytesToHex((await mnemonicToEntropy(v[1]))!), v[0]);
        expect(bytesToHex(await mnemonicToSeed(v[1], passphrase: 'TREZOR')), v[2]);
      });
    }
  });

  group('SLIP-0010 Ed25519 vector 1', () {
    final seed = hexToBytes('000102030405060708090a0b0c0d0e0f');
    test('m', () async => expect(bytesToHex(await slip10DeriveEd25519(seed, [])),
        '2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7'));
    test("m/0'/1'", () async => expect(bytesToHex(await slip10DeriveEd25519(seed, [0, 1])),
        'b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2'));
    test('rejects out-of-range indices', () async {
      await expectLater(slip10DeriveEd25519(seed, [-1]), throwsRangeError);
      await expectLater(slip10DeriveEd25519(seed, [0x80000000]), throwsRangeError);
    });
  });

  group('seed phrases', () {
    test('12 and 24 words, valid', () async {
      expect((await generateMnemonic()).split(' '), hasLength(24));
      expect((await generateMnemonic(words: 12)).split(' '), hasLength(12));
      expect(await isValidMnemonic(await generateMnemonic()), isTrue);
    });

    test('tolerates spacing and case', () async {
      final a = await walletFromMnemonic(phrase);
      final b = await walletFromMnemonic('  ${phrase.toUpperCase().replaceAll(' ', '   ')}');
      expect(b, a);
      expect(a.path, "m/44'/7337'/0'/0'/0'");
    });

    test('passphrase, account and index change the wallet', () async {
      final base = (await walletFromMnemonic(phrase)).address;
      expect((await walletFromMnemonic(phrase, passphrase: 'x')).address, isNot(base));
      expect((await walletFromMnemonic(phrase, account: 1)).address, isNot(base));
      expect((await walletFromMnemonic(phrase, index: 1)).address, isNot(base));
    });

    test('rejects bad checksums and unknown words', () async {
      await expectLater(walletFromMnemonic(phrase.replaceAll('about', 'abandon')), throwsArgumentError);
      expect(await isValidMnemonic('hello world'), isFalse);
    });
  });

  group('sign / verify', () {
    late Wallet alice;
    late Wallet bob;
    setUpAll(() async {
      alice = await generateWallet();
      bob = await generateWallet();
    });

    test('address, restore, determinism', () async {
      expect(alice.address, matches(RegExp(r'^pt[0-9a-f]{40}$')));
      expect(isAddress(alice.address), isTrue);
      expect(await addressFromPublicKey(alice.publicKey), alice.address);
      expect(await walletFromPrivateKey(alice.privateKey), alice);
      final sig = await signMessage(alice.privateKey, 'hello');
      expect(await signMessage(alice.privateKey, 'hello'), sig);
      expect(await verifyMessage(alice.address.toUpperCase(), 'hello', sig), isTrue);
      expect(await signerAddress(sig), alice.address);
    });

    test('string and UTF-8 bytes sign the same', () async {
      const m = 'ünïcödé ✓ 日本語';
      expect(await signMessage(alice.privateKey, utf8.encode(m)), await signMessage(alice.privateKey, m));
    });

    test('rejects tampering', () async {
      final sig = await signMessage(alice.privateKey, 'pay 1');
      expect(await verifyMessage(alice.address, 'pay 100', sig), isFalse);
      expect(await verifyMessage(bob.address, 'pay 1', sig), isFalse);
      final bytes = base64urlToBytes(sig)!;
      final swapped = [...hexToBytes(bob.publicKey), ...bytes.sublist(32)];
      expect(await verifyMessage(bob.address, 'pay 1', bytesToBase64url(swapped)), isFalse);
      final flipped = [...bytes]..[95] ^= 1;
      expect(await verifyMessage(alice.address, 'pay 1', bytesToBase64url(flipped)), isFalse);
    });

    test('never throws on garbage', () async {
      expect(await verifyMessage(alice.address, 'm', 'junk'), isFalse);
      expect(await verifyMessage('', '', ''), isFalse);
      expect(await verifyMessage(null, null, null), isFalse);
      expect(await verifyMessage(alice.address, 'm', '!' * 128), isFalse);
      expect(await signerAddress('junk'), isNull);
    });

    test('rejects malformed private keys', () async {
      await expectLater(signMessage('abc', 'x'), throwsArgumentError);
    });
  });

  group('PteriSigner', () {
    test('matches signMessage and does not expose the key', () async {
      final w = await generateWallet();
      final s = await PteriSigner.fromPrivateKey(w.privateKey);
      expect(s.address, w.address);
      expect(s.publicKey, w.publicKey);
      expect(await s.signMessage('x'), await signMessage(w.privateKey, 'x'));
      expect(jsonEncode(s.toJson()), isNot(contains(w.privateKey)));
    });

    test('fromMnemonic carries the path', () async {
      expect((await PteriSigner.fromMnemonic(phrase, index: 3)).path, "m/44'/7337'/0'/0'/3'");
    });
  });
}
