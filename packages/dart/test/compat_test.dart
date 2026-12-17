// Byte-for-byte compatibility with the JS SDK, using the shared vectors in
// packages/sdk/test. Run from packages/dart: `dart test`.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:pteri_sdk/pteri_sdk.dart';
import 'package:test/test.dart';

Map<String, dynamic> _load(String name) => jsonDecode(
    File('../sdk/test/$name').readAsStringSync()) as Map<String, dynamic>;

void main() {
  final vectors = _load('vectors.json');
  final envVectors = _load('envelope-vectors.json');

  test('frozen constants match', () {
    expect(vectors['messagePrefix'], messagePrefix);
    expect(vectors['coinType'], pteriCoinType);
    expect(envVectors['envelopePrefix'], envelopePrefix);
  });

  for (final v in (vectors['mnemonicWallets'] as List).cast<Map>()) {
    test('mnemonic wallet ${v['path']} pass=${jsonEncode(v['passphrase'])}',
        () async {
      final w = await walletFromMnemonic(
        v['mnemonic'] as String,
        passphrase: v['passphrase'] as String,
        account: v['account'] as int,
        index: v['index'] as int,
      );
      expect(w.privateKey, v['privateKey']);
      expect(w.publicKey, v['publicKey']);
      expect(w.address, v['address']);
      expect(w.path, v['path']);
      final signer = await PteriSigner.fromMnemonic(
        v['mnemonic'] as String,
        passphrase: v['passphrase'] as String,
        account: v['account'] as int,
        index: v['index'] as int,
      );
      for (final s in (v['signatures'] as List).cast<Map>()) {
        final message = s['message'] as String;
        expect(await signMessage(w.privateKey, message), s['signature']);
        expect(await signer.signMessage(message), s['signature']);
        expect(await verifyMessage(w.address, message, s['signature']), isTrue);
      }
    });
  }

  for (final v in (vectors['privateKeyWallets'] as List).cast<Map>()) {
    test('private key wallet ${v['address']}', () async {
      final w = await walletFromPrivateKey(v['privateKey'] as String);
      expect(w.publicKey, v['publicKey']);
      expect(w.address, v['address']);
      for (final s in (v['signatures'] as List).cast<Map>()) {
        expect(await signMessage(w.privateKey, s['message'] as String),
            s['signature']);
      }
    });
  }

  for (final c in (envVectors['cases'] as List).cast<Map>()) {
    test('envelope vector: ${c['name']}', () async {
      final signedJson = c['signed'] as Map<String, dynamic>;
      final parsed = SignedEnvelope.parse(signedJson);
      final e = parsed.envelope;
      expect(canonicalizeEnvelope(e), c['canonical']);

      final resigned = await signEnvelope(
        c['privateKey'] as String,
        e.payload,
        nonce: e.nonce,
        now: e.timestamp,
        ttl: Duration(milliseconds: e.expiresAt - e.timestamp),
        audience: e.audience,
      );
      expect(resigned.address, signedJson['address']);
      expect(resigned.signature, signedJson['signature']);
      expect(jsonDecode(resigned.toJsonString()), signedJson);

      final r = await verifyEnvelope(signedJson,
          now: c['verifyAt'] as int, audience: e.audience);
      expect(r.valid, isTrue, reason: r.toString());
      expect(r.signer, signedJson['address']);
    });
  }

  test('the published Swagger example still verifies', () async {
    expect(
      await verifyMessage(
        'ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9',
        'hello pteri',
        'aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y-rxhFeOxCox5J1prnoqVNQtB6yuZuxBnRpbLPmGyRUmePgtmV_MZtWxKLB6ocXjvyeQnPbf3g5oNofeVP1G8wG',
      ),
      isTrue,
    );
  });
}
