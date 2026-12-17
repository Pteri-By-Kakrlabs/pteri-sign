// Replay-protected envelopes (ADR-003, docs/SPEC.md §4).
//
// An envelope binds a payload to a random nonce and a short validity window
// (at most 300 s), and optionally to an audience, so a captured signature is
// useless elsewhere or later. Verification is stateless; add a NonceStore to
// also reject duplicates inside the window.
import 'dart:async';
import 'dart:convert';

import 'encoding.dart';
import 'keys.dart';
import 'primitives.dart';
import 'signer.dart';

const envelopeVersion = 1;

/// Hard upper bound on expiresAt - timestamp.
const maxEnvelopeTtl = Duration(milliseconds: 300000);
const defaultEnvelopeTtl = Duration(seconds: 60);
const defaultClockSkew = Duration(seconds: 30);

const _maxSafeInt = 9007199254740991;
const _maxAudience = 256;
final _nonceRe = RegExp(r'^[A-Za-z0-9_-]{16,128}$');
const _allowedFields = {
  'v',
  'payload',
  'nonce',
  'timestamp',
  'expiresAt',
  'audience',
};

/// Why an envelope was rejected. [code] matches the JS and .NET SDKs.
enum EnvelopeError {
  malformed('MALFORMED'),
  unsupportedVersion('UNSUPPORTED_VERSION'),
  ttlTooLong('TTL_TOO_LONG'),
  notYetValid('NOT_YET_VALID'),
  expired('EXPIRED'),
  audienceMismatch('AUDIENCE_MISMATCH'),
  addressMismatch('ADDRESS_MISMATCH'),
  badSignature('BAD_SIGNATURE'),
  replayed('REPLAYED'),
  nonceStoreError('NONCE_STORE_ERROR');

  final String code;
  const EnvelopeError(this.code);
}

class Envelope {
  final int v;

  /// The attested data. Use jsonEncode() for structured data.
  final String payload;

  /// Random, unique per envelope (base64url, 16-128 chars).
  final String nonce;

  /// Issued-at, Unix epoch milliseconds.
  final int timestamp;

  /// Expiry, Unix epoch milliseconds. expiresAt - timestamp <= 300 000.
  final int expiresAt;

  /// Optional intended verifier, e.g. "api.example.com".
  final String? audience;

  const Envelope({
    this.v = envelopeVersion,
    required this.payload,
    required this.nonce,
    required this.timestamp,
    required this.expiresAt,
    this.audience,
  });

  /// Keys in canonical order; "audience" omitted when absent.
  Map<String, Object> toJson() => {
        'v': v,
        if (audience != null) 'audience': audience!,
        'nonce': nonce,
        'timestamp': timestamp,
        'expiresAt': expiresAt,
        'payload': payload,
      };
}

class SignedEnvelope {
  final Envelope envelope;

  /// Address of the signer.
  final String address;

  /// Signature over [canonicalizeEnvelope] with the envelope prefix.
  final String signature;

  const SignedEnvelope({
    required this.envelope,
    required this.address,
    required this.signature,
  });

  Map<String, Object> toJson() => {
        'envelope': envelope.toJson(),
        'address': address,
        'signature': signature,
      };

  /// Wire format (JSON), ready to send.
  String toJsonString() => jsonEncode(toJson());

  /// Parse from JSON text or a decoded map. Throws [FormatException] if malformed.
  static SignedEnvelope parse(Object json) {
    final r = _parse(json is String ? _tryDecode(json) : json);
    if (r == null) throw const FormatException('Malformed signed envelope');
    return r;
  }
}

/// Atomic "remember until expiry" store. Return true if [key] was new (and is
/// now stored), false if already present. Throwing makes verification fail
/// closed with [EnvelopeError.nonceStoreError].
abstract interface class NonceStore {
  FutureOr<bool> checkAndSet(String key, int expiresAt, int now);
}

class VerifyEnvelopeResult {
  final bool valid;

  /// Present when [valid].
  final Envelope? envelope;

  /// Address embedded in the signature, if it could be read.
  final String? signer;

  /// Present when not [valid].
  final EnvelopeError? reason;

  const VerifyEnvelopeResult._(
      this.valid, this.envelope, this.signer, this.reason);

  @override
  String toString() => valid
      ? 'VerifyEnvelopeResult(valid, signer: $signer)'
      : 'VerifyEnvelopeResult(${reason!.code}, signer: $signer)';
}

/// Fresh random nonce: 16 bytes, base64url (22 chars).
String createNonce() => bytesToBase64url(randomBytes(16));

/// Build (but do not sign) an envelope.
Envelope createEnvelope(
  String payload, {
  Duration ttl = defaultEnvelopeTtl,
  String? audience,
  String? nonce,
  int? now,
}) {
  final ttlMs = ttl.inMilliseconds;
  if (ttlMs <= 0 || ttlMs > maxEnvelopeTtl.inMilliseconds) {
    throw RangeError('ttl must be between 1 ms and 300 s');
  }
  final timestamp = now ?? DateTime.now().millisecondsSinceEpoch;
  final e = Envelope(
    payload: payload,
    nonce: nonce ?? createNonce(),
    timestamp: timestamp,
    expiresAt: timestamp + ttlMs,
    audience: audience,
  );
  final problem = _checkShape(e);
  if (problem != null) throw ArgumentError('Invalid envelope: $problem');
  return e;
}

/// The exact string that is signed: fixed key order, no whitespace,
/// ECMAScript JSON.stringify escaping. "audience" omitted when absent.
String canonicalizeEnvelope(Envelope e) {
  final b = StringBuffer('{"v":${e.v}');
  if (e.audience != null) b.write(',"audience":${jsonStringLiteral(e.audience!)}');
  b
    ..write(',"nonce":${jsonStringLiteral(e.nonce)}')
    ..write(',"timestamp":${e.timestamp}')
    ..write(',"expiresAt":${e.expiresAt}')
    ..write(',"payload":${jsonStringLiteral(e.payload)}}');
  return b.toString();
}

/// Create and sign an envelope. [signer] is a [PteriSigner] or a private key (hex or bytes).
Future<SignedEnvelope> signEnvelope(
  Object signer,
  String payload, {
  Duration ttl = defaultEnvelopeTtl,
  String? audience,
  String? nonce,
  int? now,
}) async {
  final s = signer is PteriSigner
      ? signer
      : await PteriSigner.fromPrivateKey(signer);
  final e = createEnvelope(payload,
      ttl: ttl, audience: audience, nonce: nonce, now: now);
  return SignedEnvelope(
    envelope: e,
    address: s.address,
    signature: await s.signCanonicalEnvelope(canonicalizeEnvelope(e)),
  );
}

/// Verify a signed envelope ([SignedEnvelope], decoded JSON map, or JSON text):
/// shape, version, TTL, time window, audience, signer, signature and
/// (optionally) nonce uniqueness. Never throws.
Future<VerifyEnvelopeResult> verifyEnvelope(
  Object? signed, {
  int? now,
  Duration maxTtl = maxEnvelopeTtl,
  Duration clockSkew = defaultClockSkew,
  String? audience,
  String? address,
  NonceStore? nonceStore,
}) async {
  VerifyEnvelopeResult fail(EnvelopeError reason, [String? signer]) =>
      VerifyEnvelopeResult._(false, null, signer, reason);

  // Same check order as the JS reference: outer shape, signer, version, then strict fields.
  final raw = signed is String ? _tryDecode(signed) : signed;
  final Object? claimed;
  final Object? sigText;
  final Object? version;
  if (raw is SignedEnvelope) {
    claimed = raw.address;
    sigText = raw.signature;
    version = raw.envelope.v;
  } else if (raw is Map && raw['envelope'] is Map) {
    claimed = raw['address'];
    sigText = raw['signature'];
    version = (raw['envelope'] as Map)['v'];
  } else {
    return fail(EnvelopeError.malformed);
  }
  if (claimed is! String || sigText is! String) {
    return fail(EnvelopeError.malformed);
  }
  final signer = await signerAddress(sigText);
  if (signer == null || !isAddress(claimed.toLowerCase())) {
    return fail(EnvelopeError.malformed, signer);
  }
  if (version != envelopeVersion) {
    return fail(EnvelopeError.unsupportedVersion, signer);
  }
  final SignedEnvelope? s = raw is SignedEnvelope ? raw : _parse(raw);
  if (s == null || _checkShape(s.envelope) != null) {
    return fail(EnvelopeError.malformed, signer);
  }
  final e = s.envelope;

  final t = now ?? DateTime.now().millisecondsSinceEpoch;
  final skew = clockSkew.inMilliseconds;
  final limit = maxTtl < maxEnvelopeTtl ? maxTtl : maxEnvelopeTtl;
  if (e.expiresAt - e.timestamp > limit.inMilliseconds) {
    return fail(EnvelopeError.ttlTooLong, signer);
  }
  if (e.timestamp > t + skew) return fail(EnvelopeError.notYetValid, signer);
  if (t - skew >= e.expiresAt) return fail(EnvelopeError.expired, signer);
  if (audience != null && e.audience != audience) {
    return fail(EnvelopeError.audienceMismatch, signer);
  }
  if (address != null && address.toLowerCase() != s.address.toLowerCase()) {
    return fail(EnvelopeError.addressMismatch, signer);
  }
  final ok = await verifyWithPrefix(
      envelopePrefix, s.address, canonicalizeEnvelope(e), s.signature);
  if (!ok) return fail(EnvelopeError.badSignature, signer);

  // Only record nonces of authentic envelopes, so forgeries cannot fill the store.
  if (nonceStore != null) {
    try {
      final fresh =
          await nonceStore.checkAndSet('$signer:${e.nonce}', e.expiresAt + skew, t);
      if (!fresh) return fail(EnvelopeError.replayed, signer);
    } catch (_) {
      return fail(EnvelopeError.nonceStoreError, signer);
    }
  }
  return VerifyEnvelopeResult._(true, e, signer, null);
}

/// In-memory [NonceStore] for one process. Entries are dropped once expired.
/// When full it fails closed (verification returns nonceStoreError) rather
/// than forgetting nonces. For several server instances use a shared store.
class MemoryNonceStore implements NonceStore {
  final int maxEntries;
  final _seen = <String, int>{};
  int _lastSweep = 0;

  MemoryNonceStore({this.maxEntries = 100000});

  int get size => _seen.length;

  @override
  bool checkAndSet(String key, int expiresAt, int now) {
    if (now - _lastSweep >= 1000 || _seen.length >= maxEntries) _sweep(now);
    final existing = _seen[key];
    if (existing != null && existing > now) return false;
    if (_seen.length >= maxEntries) {
      throw StateError('Nonce store is full');
    }
    _seen[key] = expiresAt;
    return true;
  }

  void _sweep(int now) {
    _lastSweep = now;
    _seen.removeWhere((_, exp) => exp <= now);
  }
}

// ── helpers ────────────────────────────────────────────────

Object? _tryDecode(String text) {
  try {
    return jsonDecode(text);
  } on FormatException {
    return null;
  }
}

int? _safeInt(Object? v) {
  if (v is int) return v;
  if (v is double && v.isFinite && v == v.truncateToDouble()) {
    return v.abs() <= _maxSafeInt ? v.toInt() : null;
  }
  return null;
}

/// Strict map -> SignedEnvelope. Null on any structural problem.
SignedEnvelope? _parse(Object? raw) {
  if (raw is! Map) return null;
  final env = raw['envelope'];
  final address = raw['address'];
  final signature = raw['signature'];
  if (env is! Map || address is! String || signature is! String) return null;
  for (final k in env.keys) {
    if (!_allowedFields.contains(k)) return null;
  }
  final v = _safeInt(env['v']);
  final timestamp = _safeInt(env['timestamp']);
  final expiresAt = _safeInt(env['expiresAt']);
  final payload = env['payload'];
  final nonce = env['nonce'];
  final audience = env['audience'];
  if (v == null || timestamp == null || expiresAt == null) return null;
  if (payload is! String || nonce is! String) return null;
  if (env.containsKey('audience') && audience is! String) return null;
  return SignedEnvelope(
    envelope: Envelope(
      v: v,
      payload: payload,
      nonce: nonce,
      timestamp: timestamp,
      expiresAt: expiresAt,
      audience: audience as String?,
    ),
    address: address,
    signature: signature,
  );
}

/// First problem with the envelope, or null if well formed.
String? _checkShape(Envelope e) {
  if (!_nonceRe.hasMatch(e.nonce)) return 'nonce must be 16-128 base64url chars';
  if (e.timestamp < 0 || e.timestamp > _maxSafeInt) {
    return 'timestamp must be a non-negative integer (ms)';
  }
  if (e.expiresAt <= e.timestamp || e.expiresAt > _maxSafeInt) {
    return 'expiresAt must be an integer after timestamp';
  }
  final a = e.audience;
  if (a != null && (a.isEmpty || a.length > _maxAudience)) {
    return 'audience must be a non-empty string up to $_maxAudience chars';
  }
  return null;
}
