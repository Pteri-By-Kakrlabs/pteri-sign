import 'package:pteri_sdk/pteri_sdk.dart';
import 'package:test/test.dart';

const t0 = 1765000000000;

void main() {
  late PteriSigner signer;
  late PteriSigner other;
  setUpAll(() async {
    signer = await PteriSigner.generate();
    other = await PteriSigner.generate();
  });

  Future<SignedEnvelope> make({
    String payload = '{"action":"transfer","amount":5}',
    Duration ttl = defaultEnvelopeTtl,
    String? audience,
    String? nonce,
    int now = t0,
  }) =>
      signEnvelope(signer, payload,
          ttl: ttl, audience: audience, nonce: nonce, now: now);

  Future<EnvelopeError?> reason(Object? s,
      {int now = t0, String? audience, String? address, Duration? maxTtl}) async {
    final r = await verifyEnvelope(s,
        now: now,
        audience: audience,
        address: address,
        maxTtl: maxTtl ?? maxEnvelopeTtl);
    expect(r.valid, isFalse);
    return r.reason;
  }

  Map<String, dynamic> json(SignedEnvelope s) =>
      Map<String, dynamic>.from(s.toJson())
        ..['envelope'] = Map<String, dynamic>.from(s.envelope.toJson());

  test('defaults: v1, 60 s TTL, 22-char nonce', () {
    final e = createEnvelope('hi', now: t0);
    expect(e.v, 1);
    expect(e.expiresAt - e.timestamp, 60000);
    expect(e.nonce, matches(RegExp(r'^[A-Za-z0-9_-]{22}$')));
    expect(createEnvelope('hi').nonce, isNot(createEnvelope('hi').nonce));
  });

  test('TTL bounds', () {
    expect(() => createEnvelope('x', ttl: const Duration(milliseconds: 300001)), throwsRangeError);
    expect(() => createEnvelope('x', ttl: Duration.zero), throwsRangeError);
    expect(() => createEnvelope('x', ttl: const Duration(seconds: 300)), returnsNormally);
  });

  test('accepts fresh envelopes as object, map and JSON text', () async {
    final s = await make();
    for (final input in [s, json(s), s.toJsonString()]) {
      final r = await verifyEnvelope(input, now: t0 + 1000);
      expect(r.valid, isTrue);
      expect(r.signer, signer.address);
      expect(r.envelope!.payload, '{"action":"transfer","amount":5}');
    }
  });

  test('EXPIRED / NOT_YET_VALID / TTL_TOO_LONG', () async {
    final s = await make(ttl: const Duration(seconds: 10));
    expect((await verifyEnvelope(s, now: t0 + 10000 + 29999)).valid, isTrue);
    expect(await reason(s, now: t0 + 10000 + 30000), EnvelopeError.expired);
    expect(await reason(await make(now: t0 + 31000)), EnvelopeError.notYetValid);
    expect(await reason(await make(ttl: const Duration(seconds: 120)), maxTtl: const Duration(seconds: 60)),
        EnvelopeError.ttlTooLong);
    final cheat = json(s)..['envelope']['expiresAt'] = t0 + 3600000;
    expect(await reason(cheat, maxTtl: const Duration(days: 1)), EnvelopeError.ttlTooLong);
  });

  test('BAD_SIGNATURE for any edited field', () async {
    final s = await make(audience: 'api.example.com');
    final edits = <String, Object>{
      'payload': 'y',
      'nonce': 'AAAAAAAAAAAAAAAAAAAAAA',
      'timestamp': t0 - 1,
      'expiresAt': t0 + 59999,
      'audience': 'evil.example.com',
    };
    for (final e in edits.entries) {
      final t = json(s)..['envelope'][e.key] = e.value;
      expect(await reason(t), EnvelopeError.badSignature, reason: e.key);
    }
    final noAud = json(s)..['envelope'].remove('audience');
    expect(await reason(noAud), EnvelopeError.badSignature);
    final otherAddr = json(s)..['address'] = other.address;
    expect(await reason(otherAddr), EnvelopeError.badSignature);
  });

  test('AUDIENCE_MISMATCH and ADDRESS_MISMATCH', () async {
    final s = await make(audience: 'a.example');
    expect(await reason(s, audience: 'b.example'), EnvelopeError.audienceMismatch);
    expect(await reason(await make(), audience: 'a.example'), EnvelopeError.audienceMismatch);
    expect(await reason(s, address: other.address), EnvelopeError.addressMismatch);
  });

  test('a plain message signature is never a valid envelope', () async {
    final s = await make();
    final forged = json(s)..['signature'] = await signer.signMessage(canonicalizeEnvelope(s.envelope));
    expect(await reason(forged), EnvelopeError.badSignature);
  });

  test('MALFORMED / UNSUPPORTED_VERSION, never throws', () async {
    final s = await make();
    for (final bad in [null, 1, 'x', '{not json', [], {}, {'envelope': {}}]) {
      expect(await reason(bad), EnvelopeError.malformed, reason: '$bad');
    }
    for (final patch in <String, Object>{'nonce': 'short', 'timestamp': 1.5, 'payload': 7, 'extra': 1, 'audience': ''}.entries) {
      final t = json(s)..['envelope'][patch.key] = patch.value;
      expect(await reason(t), EnvelopeError.malformed, reason: patch.key);
    }
    final v2 = json(s)..['envelope']['v'] = 2;
    expect(await reason(v2), EnvelopeError.unsupportedVersion);
    // Version is checked before the strict field rules, as in the JS SDK.
    final v2Extra = json(s)
      ..['envelope']['v'] = 2
      ..['envelope']['newField'] = true;
    expect(await reason(v2Extra), EnvelopeError.unsupportedVersion);
    final noAddress = json(s)..remove('address');
    final r = await verifyEnvelope(noAddress, now: t0);
    expect(r.reason, EnvelopeError.malformed);
    expect(r.signer, isNull);
  });

  test('nonce store: REPLAYED, forgeries not recorded, fail closed', () async {
    final store = MemoryNonceStore();
    final s = await make();
    final forged = json(s)..['envelope']['payload'] = 'evil';
    await verifyEnvelope(forged, now: t0, nonceStore: store);
    expect(store.size, 0);
    expect((await verifyEnvelope(s, now: t0, nonceStore: store)).valid, isTrue);
    expect((await verifyEnvelope(s, now: t0 + 1, nonceStore: store)).reason, EnvelopeError.replayed);

    final tiny = MemoryNonceStore(maxEntries: 1);
    expect((await verifyEnvelope(await make(), now: t0, nonceStore: tiny)).valid, isTrue);
    expect((await verifyEnvelope(await make(), now: t0, nonceStore: tiny)).reason, EnvelopeError.nonceStoreError);
  });

  test('canonical form', () {
    const e = Envelope(payload: 'p', nonce: 'n', timestamp: 1, expiresAt: 2, audience: 'a');
    expect(canonicalizeEnvelope(e), '{"v":1,"audience":"a","nonce":"n","timestamp":1,"expiresAt":2,"payload":"p"}');
  });
}
