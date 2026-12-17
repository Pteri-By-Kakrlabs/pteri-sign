// Replay-protected envelopes (ADR-003, docs/SPEC.md §4).
//
// An envelope binds a payload to a random nonce and a short validity window
// (at most 300 s), and optionally to an audience, so a captured signature is
// useless elsewhere or later. Verification is stateless; add an INonceStore to
// also reject duplicates inside the window.
using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Pteri.Sdk;

/// <summary>An unsigned envelope.</summary>
public sealed class Envelope
{
    public Envelope(string payload, string nonce, long timestamp, long expiresAt, string? audience = null, int v = PteriEnvelope.Version)
    {
        V = v;
        Payload = payload;
        Nonce = nonce;
        Timestamp = timestamp;
        ExpiresAt = expiresAt;
        Audience = audience;
    }

    public int V { get; }

    /// <summary>The attested data. Serialize structured data to JSON first.</summary>
    public string Payload { get; }

    /// <summary>Random, unique per envelope (base64url, 16-128 chars).</summary>
    public string Nonce { get; }

    /// <summary>Issued-at, Unix epoch milliseconds.</summary>
    public long Timestamp { get; }

    /// <summary>Expiry, Unix epoch milliseconds. ExpiresAt - Timestamp &lt;= 300 000.</summary>
    public long ExpiresAt { get; }

    /// <summary>Optional intended verifier, e.g. "api.example.com".</summary>
    public string? Audience { get; }

    /// <summary>The exact string that is signed (see <see cref="PteriEnvelope.Canonicalize"/>).</summary>
    public string ToCanonicalJson() => PteriEnvelope.Canonicalize(this);
}

/// <summary>An envelope with its signer's address and signature. Send <see cref="ToJson"/> over the wire.</summary>
public sealed class SignedEnvelope
{
    public SignedEnvelope(Envelope envelope, string address, string signature)
    {
        Envelope = envelope;
        Address = address;
        Signature = signature;
    }

    public Envelope Envelope { get; }
    public string Address { get; }
    public string Signature { get; }

    /// <summary>Wire format: {"envelope":{…canonical…},"address":"pt…","signature":"…"}</summary>
    public string ToJson() =>
        "{\"envelope\":" + PteriEnvelope.Canonicalize(Envelope) +
        ",\"address\":" + PteriEncoding.JsonStringLiteral(Address) +
        ",\"signature\":" + PteriEncoding.JsonStringLiteral(Signature) + "}";

    /// <summary>Strict parse. Returns null if the JSON is not a well-formed signed envelope.</summary>
    public static SignedEnvelope? TryParse(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            return PteriEnvelope.FromJsonElement(doc.RootElement, out _);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
        {
            // InvalidOperationException: e.g. a string containing a lone surrogate escape.
            return null;
        }
    }
}

/// <summary>Why an envelope was rejected. <see cref="EnvelopeErrorExtensions.Code"/> matches the JS and Dart SDKs.</summary>
public enum EnvelopeError
{
    Malformed,
    UnsupportedVersion,
    TtlTooLong,
    NotYetValid,
    Expired,
    AudienceMismatch,
    AddressMismatch,
    BadSignature,
    Replayed,
    NonceStoreError,
}

public static class EnvelopeErrorExtensions
{
    /// <summary>Wire code, e.g. "EXPIRED".</summary>
    public static string Code(this EnvelopeError e) => e switch
    {
        EnvelopeError.Malformed => "MALFORMED",
        EnvelopeError.UnsupportedVersion => "UNSUPPORTED_VERSION",
        EnvelopeError.TtlTooLong => "TTL_TOO_LONG",
        EnvelopeError.NotYetValid => "NOT_YET_VALID",
        EnvelopeError.Expired => "EXPIRED",
        EnvelopeError.AudienceMismatch => "AUDIENCE_MISMATCH",
        EnvelopeError.AddressMismatch => "ADDRESS_MISMATCH",
        EnvelopeError.BadSignature => "BAD_SIGNATURE",
        EnvelopeError.Replayed => "REPLAYED",
        EnvelopeError.NonceStoreError => "NONCE_STORE_ERROR",
        _ => throw new ArgumentOutOfRangeException(nameof(e)),
    };
}

public sealed class VerifyEnvelopeResult
{
    private VerifyEnvelopeResult(bool valid, Envelope? envelope, string? signer, EnvelopeError? reason)
    {
        Valid = valid;
        Envelope = envelope;
        Signer = signer;
        Reason = reason;
    }

    public bool Valid { get; }

    /// <summary>Present when valid.</summary>
    public Envelope? Envelope { get; }

    /// <summary>Address embedded in the signature, if it could be read.</summary>
    public string? Signer { get; }

    /// <summary>Present when not valid.</summary>
    public EnvelopeError? Reason { get; }

    /// <summary>Wire code of <see cref="Reason"/>, e.g. "REPLAYED"; null when valid.</summary>
    public string? ReasonCode => Reason?.Code();

    internal static VerifyEnvelopeResult Ok(Envelope e, string signer) => new(true, e, signer, null);
    internal static VerifyEnvelopeResult Fail(EnvelopeError reason, string? signer) => new(false, null, signer, reason);

    public override string ToString() => Valid ? $"Valid (signer {Signer})" : $"{ReasonCode} (signer {Signer})";
}

/// <summary>
/// Atomic "remember until expiry" store. Return true if the key was new (and is now stored),
/// false if it was already present. Throwing makes verification fail closed with NonceStoreError.
/// Implement over Redis (SET key 1 PX ttl NX), a database, etc.
/// </summary>
public interface INonceStore
{
    Task<bool> CheckAndSetAsync(string key, long expiresAt, long now, CancellationToken cancellationToken = default);
}

public sealed class CreateEnvelopeOptions
{
    /// <summary>Validity window. Default 60 s, max 300 s.</summary>
    public TimeSpan Ttl { get; set; } = PteriEnvelope.DefaultTtl;
    public string? Audience { get; set; }
    /// <summary>Override the random nonce (mainly for tests).</summary>
    public string? Nonce { get; set; }
    /// <summary>Override the clock (Unix ms).</summary>
    public long? Now { get; set; }
}

public sealed class VerifyEnvelopeOptions
{
    /// <summary>Current time (Unix ms). Default: now.</summary>
    public long? Now { get; set; }
    /// <summary>Reject envelopes with a longer window. Default and max 300 s.</summary>
    public TimeSpan MaxTtl { get; set; } = PteriEnvelope.MaxTtl;
    /// <summary>Tolerated clock difference. Default 30 s.</summary>
    public TimeSpan ClockSkew { get; set; } = PteriEnvelope.DefaultClockSkew;
    /// <summary>If set, the envelope's audience must equal this exactly.</summary>
    public string? Audience { get; set; }
    /// <summary>If set, the envelope must be signed by this address.</summary>
    public string? Address { get; set; }
    /// <summary>If set, each (address, nonce) is accepted only once.</summary>
    public INonceStore? NonceStore { get; set; }
}

/// <summary>Create, sign and verify replay-protected envelopes.</summary>
public static class PteriEnvelope
{
    public const int Version = 1;
    public static readonly TimeSpan MaxTtl = TimeSpan.FromMilliseconds(300_000);
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan DefaultClockSkew = TimeSpan.FromSeconds(30);

    private const long MaxSafeInteger = 9007199254740991;
    private const int MaxAudience = 256;
    private static readonly Regex NonceRe = new(@"^[A-Za-z0-9_-]{16,128}\z", RegexOptions.CultureInvariant);
    private static readonly HashSet<string> AllowedFields = new(StringComparer.Ordinal)
    {
        "v", "payload", "nonce", "timestamp", "expiresAt", "audience",
    };

    /// <summary>Fresh random nonce: 16 bytes, base64url (22 chars).</summary>
    public static string CreateNonce() => PteriEncoding.BytesToBase64Url(Primitives.RandomBytes(16));

    /// <summary>Build (but do not sign) an envelope.</summary>
    public static Envelope Create(string payload, CreateEnvelopeOptions? options = null)
    {
        if (payload is null) throw new ArgumentNullException(nameof(payload));
        options ??= new CreateEnvelopeOptions();
        var ttl = (long)options.Ttl.TotalMilliseconds;
        if (ttl <= 0 || ttl > (long)MaxTtl.TotalMilliseconds)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Ttl must be between 1 ms and 300 s");
        }
        var timestamp = options.Now ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var e = new Envelope(payload, options.Nonce ?? CreateNonce(), timestamp, timestamp + ttl, options.Audience);
        var problem = CheckShape(e);
        if (problem is not null) throw new ArgumentException("Invalid envelope: " + problem, nameof(options));
        return e;
    }

    /// <summary>
    /// The exact string that is signed: fixed key order, no whitespace, ECMAScript JSON.stringify escaping.
    /// {"v":1,"audience":…,"nonce":…,"timestamp":…,"expiresAt":…,"payload":…} ("audience" omitted when absent).
    /// </summary>
    public static string Canonicalize(Envelope e)
    {
        var b = new StringBuilder();
        b.Append("{\"v\":").Append(e.V.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (e.Audience is not null) b.Append(",\"audience\":").Append(PteriEncoding.JsonStringLiteral(e.Audience));
        b.Append(",\"nonce\":").Append(PteriEncoding.JsonStringLiteral(e.Nonce));
        b.Append(",\"timestamp\":").Append(e.Timestamp.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"expiresAt\":").Append(e.ExpiresAt.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"payload\":").Append(PteriEncoding.JsonStringLiteral(e.Payload)).Append('}');
        return b.ToString();
    }

    /// <summary>Create and sign an envelope.</summary>
    public static SignedEnvelope Sign(PteriSigner signer, string payload, CreateEnvelopeOptions? options = null)
    {
        if (signer is null) throw new ArgumentNullException(nameof(signer));
        var e = Create(payload, options);
        return new SignedEnvelope(e, signer.Address, signer.SignCanonicalEnvelope(Canonicalize(e)));
    }

    /// <summary>Create and sign an envelope with a raw private key (hex).</summary>
    public static SignedEnvelope Sign(string privateKeyHex, string payload, CreateEnvelopeOptions? options = null)
    {
        using var signer = PteriSigner.FromPrivateKey(privateKeyHex);
        return Sign(signer, payload, options);
    }

    /// <summary>Verify a signed envelope received as JSON text. Never throws (except for cancellation).</summary>
    public static Task<VerifyEnvelopeResult> VerifyJsonAsync(string? json, VerifyEnvelopeOptions? options = null, CancellationToken cancellationToken = default)
    {
        SignedEnvelope? parsed;
        VerifyEnvelopeResult? early;
        try
        {
            early = PreCheck(json, out parsed);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
        {
            // InvalidOperationException: e.g. a string containing a lone surrogate escape.
            early = VerifyEnvelopeResult.Fail(EnvelopeError.Malformed, null);
            parsed = null;
        }
        return early is not null ? Task.FromResult(early) : VerifyAsync(parsed, options, cancellationToken);
    }

    /// <summary>Same check order as the JS reference: outer shape, signer, version, then strict fields.</summary>
    private static VerifyEnvelopeResult? PreCheck(string? json, out SignedEnvelope? parsed)
    {
        parsed = null;
        if (json is null) return VerifyEnvelopeResult.Fail(EnvelopeError.Malformed, null);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("envelope", out var env) || env.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("address", out var addrEl) || addrEl.ValueKind != JsonValueKind.String ||
            !root.TryGetProperty("signature", out var sigEl) || sigEl.ValueKind != JsonValueKind.String)
        {
            return VerifyEnvelopeResult.Fail(EnvelopeError.Malformed, null);
        }
        var signer = PteriCrypto.SignerAddress(sigEl.GetString());
        if (signer is null || !PteriCrypto.IsAddress(addrEl.GetString()!.ToLowerInvariant()))
        {
            return VerifyEnvelopeResult.Fail(EnvelopeError.Malformed, signer);
        }
        // JS: e.v !== 1 (so 1, 1.0 and 1e0 are version 1; anything else, or missing, is not).
        if (!env.TryGetProperty("v", out var vEl) || vEl.ValueKind != JsonValueKind.Number || !vEl.TryGetDouble(out var v) || v != Version)
        {
            return VerifyEnvelopeResult.Fail(EnvelopeError.UnsupportedVersion, signer);
        }
        parsed = FromJsonElement(root, out _);
        return parsed is null ? VerifyEnvelopeResult.Fail(EnvelopeError.Malformed, signer) : null;
    }

    /// <summary>
    /// Verify a signed envelope: shape, version, TTL, time window, audience, signer, signature and
    /// (optionally) nonce uniqueness. Never throws (except for cancellation).
    /// </summary>
    public static async Task<VerifyEnvelopeResult> VerifyAsync(SignedEnvelope? signed, VerifyEnvelopeOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new VerifyEnvelopeOptions();
        if (signed?.Envelope is null || signed.Address is null || signed.Signature is null)
        {
            return VerifyEnvelopeResult.Fail(EnvelopeError.Malformed, null);
        }
        var signer = PteriCrypto.SignerAddress(signed.Signature);
        if (signer is null || !PteriCrypto.IsAddress(signed.Address.ToLowerInvariant()))
        {
            return VerifyEnvelopeResult.Fail(EnvelopeError.Malformed, signer);
        }
        var e = signed.Envelope;
        if (e.V != Version) return VerifyEnvelopeResult.Fail(EnvelopeError.UnsupportedVersion, signer);
        if (CheckShape(e) is not null) return VerifyEnvelopeResult.Fail(EnvelopeError.Malformed, signer);

        var now = options.Now ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var skew = (long)options.ClockSkew.TotalMilliseconds;
        var maxTtl = (long)Math.Min(options.MaxTtl.TotalMilliseconds, MaxTtl.TotalMilliseconds);
        if (e.ExpiresAt - e.Timestamp > maxTtl) return VerifyEnvelopeResult.Fail(EnvelopeError.TtlTooLong, signer);
        if (e.Timestamp > now + skew) return VerifyEnvelopeResult.Fail(EnvelopeError.NotYetValid, signer);
        if (now - skew >= e.ExpiresAt) return VerifyEnvelopeResult.Fail(EnvelopeError.Expired, signer);
        if (options.Audience is not null && !string.Equals(e.Audience, options.Audience, StringComparison.Ordinal))
        {
            return VerifyEnvelopeResult.Fail(EnvelopeError.AudienceMismatch, signer);
        }
        if (options.Address is not null && !string.Equals(options.Address.ToLowerInvariant(), signed.Address.ToLowerInvariant(), StringComparison.Ordinal))
        {
            return VerifyEnvelopeResult.Fail(EnvelopeError.AddressMismatch, signer);
        }
        var ok = PteriCrypto.VerifyWithPrefix(PteriCrypto.EnvelopePrefix, signed.Address, PteriEncoding.Utf8Bytes(Canonicalize(e)), signed.Signature);
        if (!ok) return VerifyEnvelopeResult.Fail(EnvelopeError.BadSignature, signer);

        // Only record nonces of authentic envelopes, so forgeries cannot fill the store.
        if (options.NonceStore is not null)
        {
            bool fresh;
            try
            {
                fresh = await options.NonceStore.CheckAndSetAsync($"{signer}:{e.Nonce}", e.ExpiresAt + skew, now, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                return VerifyEnvelopeResult.Fail(EnvelopeError.NonceStoreError, signer);
            }
            if (!fresh) return VerifyEnvelopeResult.Fail(EnvelopeError.Replayed, signer);
        }
        return VerifyEnvelopeResult.Ok(e, signer);
    }

    // ── helpers ────────────────────────────────────────────

    /// <summary>Strict JSON -> SignedEnvelope. Returns null on any structural problem; outputs the raw signature if present.</summary>
    internal static SignedEnvelope? FromJsonElement(JsonElement root, out string? signature)
    {
        signature = null;
        if (root.ValueKind != JsonValueKind.Object) return null;
        if (root.TryGetProperty("signature", out var sigEl) && sigEl.ValueKind == JsonValueKind.String) signature = sigEl.GetString();
        if (!root.TryGetProperty("envelope", out var env) || env.ValueKind != JsonValueKind.Object) return null;
        if (!root.TryGetProperty("address", out var addrEl) || addrEl.ValueKind != JsonValueKind.String) return null;
        if (signature is null) return null;

        foreach (var p in env.EnumerateObject())
        {
            if (!AllowedFields.Contains(p.Name)) return null;
        }
        if (!TryGetSafeInt(env, "v", out var v) || !TryGetSafeInt(env, "timestamp", out var ts) || !TryGetSafeInt(env, "expiresAt", out var exp)) return null;
        if (!TryGetString(env, "payload", out var payload) || !TryGetString(env, "nonce", out var nonce)) return null;
        string? audience = null;
        if (env.TryGetProperty("audience", out var audEl))
        {
            if (audEl.ValueKind != JsonValueKind.String) return null;
            audience = audEl.GetString();
        }
        if (v < int.MinValue || v > int.MaxValue) return null;
        return new SignedEnvelope(new Envelope(payload!, nonce!, ts, exp, audience, (int)v), addrEl.GetString()!, signature);
    }

    private static bool TryGetString(JsonElement obj, string name, out string? value)
    {
        value = null;
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.String) return false;
        value = el.GetString();
        return value is not null;
    }

    /// <summary>Integer that JavaScript represents exactly (accepts 1000, 1e3 and 1000.0, like JSON.parse + Number.isSafeInteger).</summary>
    private static bool TryGetSafeInt(JsonElement obj, string name, out long value)
    {
        value = 0;
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.Number) return false;
        if (el.TryGetInt64(out value)) return value >= -MaxSafeInteger && value <= MaxSafeInteger;
        if (el.TryGetDouble(out var d) && !double.IsInfinity(d) && Math.Floor(d) == d && Math.Abs(d) <= MaxSafeInteger)
        {
            value = (long)d;
            return true;
        }
        return false;
    }

    /// <summary>First problem with the envelope, or null if well formed.</summary>
    private static string? CheckShape(Envelope e)
    {
        if (e.Payload is null) return "payload must be a string";
        if (e.Nonce is null || !NonceRe.IsMatch(e.Nonce)) return "nonce must be 16-128 base64url chars";
        if (e.Timestamp < 0 || e.Timestamp > MaxSafeInteger) return "timestamp must be a non-negative integer (ms)";
        if (e.ExpiresAt <= e.Timestamp || e.ExpiresAt > MaxSafeInteger) return "expiresAt must be an integer after timestamp";
        if (e.Audience is not null && (e.Audience.Length == 0 || e.Audience.Length > MaxAudience))
        {
            return $"audience must be a non-empty string up to {MaxAudience} chars";
        }
        return null;
    }
}

/// <summary>
/// In-memory <see cref="INonceStore"/> for one process (thread-safe). Entries are dropped once expired.
/// When full it fails closed (verification returns NonceStoreError) rather than forgetting nonces.
/// For several server instances use a shared store such as Redis.
/// </summary>
public sealed class MemoryNonceStore : INonceStore
{
    private readonly Dictionary<string, long> _seen = new(StringComparer.Ordinal);
    private readonly object _lock = new();
    private readonly int _maxEntries;
    private long _lastSweep;

    public MemoryNonceStore(int maxEntries = 100_000) => _maxEntries = maxEntries;

    public int Count
    {
        get { lock (_lock) return _seen.Count; }
    }

    public Task<bool> CheckAndSetAsync(string key, long expiresAt, long now, CancellationToken cancellationToken = default) =>
        Task.FromResult(CheckAndSet(key, expiresAt, now));

    public bool CheckAndSet(string key, long expiresAt, long now)
    {
        lock (_lock)
        {
            if (now - _lastSweep >= 1000 || _seen.Count >= _maxEntries) Sweep(now);
            if (_seen.TryGetValue(key, out var existing) && existing > now) return false;
            if (_seen.Count >= _maxEntries) throw new InvalidOperationException("Nonce store is full");
            _seen[key] = expiresAt;
            return true;
        }
    }

    private void Sweep(long now)
    {
        _lastSweep = now;
        var expired = new List<string>();
        foreach (var kv in _seen) if (kv.Value <= now) expired.Add(kv.Key);
        foreach (var k in expired) _seen.Remove(k);
    }
}
