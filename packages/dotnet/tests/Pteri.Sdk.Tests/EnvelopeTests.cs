using System.Text.Json.Nodes;
using Pteri.Sdk;
using Xunit;

namespace Pteri.Sdk.Tests;

public class EnvelopeTests : IDisposable
{
    private const long T0 = 1765000000000;
    private readonly PteriSigner _signer = PteriSigner.Generate();
    private readonly PteriSigner _other = PteriSigner.Generate();

    public void Dispose()
    {
        _signer.Dispose();
        _other.Dispose();
    }

    private SignedEnvelope Make(string payload = "{\"action\":\"transfer\",\"amount\":5}", TimeSpan? ttl = null, string? audience = null, long now = T0, string? nonce = null) =>
        PteriEnvelope.Sign(_signer, payload, new CreateEnvelopeOptions
        {
            Ttl = ttl ?? PteriEnvelope.DefaultTtl,
            Audience = audience,
            Now = now,
            Nonce = nonce,
        });

    private static JsonObject Json(SignedEnvelope s) => JsonNode.Parse(s.ToJson())!.AsObject();

    private static async Task<EnvelopeError?> Reason(string json, long now = T0, string? audience = null, string? address = null, TimeSpan? maxTtl = null)
    {
        var r = await PteriEnvelope.VerifyJsonAsync(json, new VerifyEnvelopeOptions
        {
            Now = now,
            Audience = audience,
            Address = address,
            MaxTtl = maxTtl ?? PteriEnvelope.MaxTtl,
        });
        Assert.False(r.Valid);
        return r.Reason;
    }

    [Fact]
    public void Defaults()
    {
        var e = PteriEnvelope.Create("hi", new CreateEnvelopeOptions { Now = T0 });
        Assert.Equal(1, e.V);
        Assert.Equal(60000, e.ExpiresAt - e.Timestamp);
        Assert.Matches("^[A-Za-z0-9_-]{22}$", e.Nonce);
        Assert.NotEqual(PteriEnvelope.Create("hi").Nonce, PteriEnvelope.Create("hi").Nonce);
        Assert.Throws<ArgumentOutOfRangeException>(() => PteriEnvelope.Create("x", new CreateEnvelopeOptions { Ttl = TimeSpan.FromMilliseconds(300001) }));
        Assert.Throws<ArgumentOutOfRangeException>(() => PteriEnvelope.Create("x", new CreateEnvelopeOptions { Ttl = TimeSpan.Zero }));
    }

    [Fact]
    public void CanonicalForm()
    {
        var e = new Envelope("p", "n", 1, 2, "a");
        Assert.Equal("{\"v\":1,\"audience\":\"a\",\"nonce\":\"n\",\"timestamp\":1,\"expiresAt\":2,\"payload\":\"p\"}", PteriEnvelope.Canonicalize(e));
    }

    [Fact]
    public async Task AcceptsFreshEnvelopeTypedAndJson()
    {
        var s = Make();
        var typed = await PteriEnvelope.VerifyAsync(s, new VerifyEnvelopeOptions { Now = T0 + 1000 });
        Assert.True(typed.Valid);
        Assert.Equal(_signer.Address, typed.Signer);
        Assert.Equal("{\"action\":\"transfer\",\"amount\":5}", typed.Envelope!.Payload);
        Assert.True((await PteriEnvelope.VerifyJsonAsync(s.ToJson(), new VerifyEnvelopeOptions { Now = T0 })).Valid);
    }

    [Fact]
    public async Task TimeWindow()
    {
        var s = Make(ttl: TimeSpan.FromSeconds(10)).ToJson();
        Assert.True((await PteriEnvelope.VerifyJsonAsync(s, new VerifyEnvelopeOptions { Now = T0 + 10000 + 29999 })).Valid);
        Assert.Equal(EnvelopeError.Expired, await Reason(s, now: T0 + 10000 + 30000));
        Assert.Equal(EnvelopeError.NotYetValid, await Reason(Make(now: T0 + 31000).ToJson()));
        Assert.Equal(EnvelopeError.TtlTooLong, await Reason(Make(ttl: TimeSpan.FromSeconds(120)).ToJson(), maxTtl: TimeSpan.FromSeconds(60)));
        var cheat = Json(Make());
        cheat["envelope"]!["expiresAt"] = T0 + 3600000;
        Assert.Equal(EnvelopeError.TtlTooLong, await Reason(cheat.ToJsonString(), maxTtl: TimeSpan.FromDays(1)));
    }

    [Fact]
    public async Task BadSignatureForAnyEditedField()
    {
        var s = Make(audience: "api.example.com");
        var edits = new Dictionary<string, JsonNode>
        {
            ["payload"] = "y",
            ["nonce"] = "AAAAAAAAAAAAAAAAAAAAAA",
            ["timestamp"] = T0 - 1,
            ["expiresAt"] = T0 + 59999,
            ["audience"] = "evil.example.com",
        };
        foreach (var (key, value) in edits)
        {
            var t = Json(s);
            t["envelope"]![key] = value;
            Assert.Equal(EnvelopeError.BadSignature, await Reason(t.ToJsonString()));
        }
        var noAud = Json(s);
        noAud["envelope"]!.AsObject().Remove("audience");
        Assert.Equal(EnvelopeError.BadSignature, await Reason(noAud.ToJsonString()));
        var otherAddr = Json(s);
        otherAddr["address"] = _other.Address;
        Assert.Equal(EnvelopeError.BadSignature, await Reason(otherAddr.ToJsonString()));
    }

    [Fact]
    public async Task AudienceAndAddressChecks()
    {
        var s = Make(audience: "a.example").ToJson();
        Assert.Equal(EnvelopeError.AudienceMismatch, await Reason(s, audience: "b.example"));
        Assert.Equal(EnvelopeError.AudienceMismatch, await Reason(Make().ToJson(), audience: "a.example"));
        Assert.Equal(EnvelopeError.AddressMismatch, await Reason(s, address: _other.Address));
    }

    [Fact]
    public async Task PlainMessageSignatureIsNeverAnEnvelope()
    {
        var s = Make();
        var forged = Json(s);
        forged["signature"] = _signer.SignMessage(PteriEnvelope.Canonicalize(s.Envelope));
        Assert.Equal(EnvelopeError.BadSignature, await Reason(forged.ToJsonString()));
    }

    [Fact]
    public async Task MalformedNeverThrows()
    {
        foreach (var bad in new[] { "null", "1", "\"x\"", "{not json", "[]", "{}", "{\"envelope\":{}}" })
        {
            Assert.Equal(EnvelopeError.Malformed, await Reason(bad));
        }
        var s = Make();
        var patches = new Dictionary<string, JsonNode> { ["nonce"] = "short", ["timestamp"] = 1.5, ["payload"] = 7, ["extra"] = 1, ["audience"] = "" };
        foreach (var (key, value) in patches)
        {
            var t = Json(s);
            t["envelope"]![key] = value;
            Assert.Equal(EnvelopeError.Malformed, await Reason(t.ToJsonString()));
        }
        var v2 = Json(s);
        v2["envelope"]!["v"] = 2;
        Assert.Equal(EnvelopeError.UnsupportedVersion, await Reason(v2.ToJsonString()));
        Assert.Equal(EnvelopeError.Malformed, (await PteriEnvelope.VerifyAsync(null)).Reason);

        // Version is checked before the strict field rules, as in the JS SDK.
        var v2Extra = Json(s);
        v2Extra["envelope"]!["v"] = 2;
        v2Extra["envelope"]!["newField"] = true;
        Assert.Equal(EnvelopeError.UnsupportedVersion, await Reason(v2Extra.ToJsonString()));

        var noAddress = Json(s);
        noAddress.Remove("address");
        var r = await PteriEnvelope.VerifyJsonAsync(noAddress.ToJsonString(), new VerifyEnvelopeOptions { Now = T0 });
        Assert.Equal(EnvelopeError.Malformed, r.Reason);
        Assert.Null(r.Signer);

        // A trailing newline is not a valid nonce (.NET "$" would allow it).
        Assert.Throws<ArgumentException>(() => PteriEnvelope.Create("x", new CreateEnvelopeOptions { Nonce = "abcdefghijklmnop\n" }));
        Assert.False(PteriCrypto.IsAddress(_signer.Address + "\n"));

        // A lone surrogate escape (valid for JSON.parse) must not throw.
        var lone = s.ToJson().Replace("\"payload\":\"", "\"payload\":\"\\ud800");
        Assert.Contains(await Reason(lone), new EnvelopeError?[] { EnvelopeError.Malformed, EnvelopeError.BadSignature });
    }

    [Fact]
    public async Task NonceStore()
    {
        var store = new MemoryNonceStore();
        var s = Make();
        var forged = Json(s);
        forged["envelope"]!["payload"] = "evil";
        await PteriEnvelope.VerifyJsonAsync(forged.ToJsonString(), new VerifyEnvelopeOptions { Now = T0, NonceStore = store });
        Assert.Equal(0, store.Count);
        Assert.True((await PteriEnvelope.VerifyAsync(s, new VerifyEnvelopeOptions { Now = T0, NonceStore = store })).Valid);
        Assert.Equal(EnvelopeError.Replayed, (await PteriEnvelope.VerifyAsync(s, new VerifyEnvelopeOptions { Now = T0 + 1, NonceStore = store })).Reason);

        var tiny = new MemoryNonceStore(1);
        Assert.True((await PteriEnvelope.VerifyAsync(Make(), new VerifyEnvelopeOptions { Now = T0, NonceStore = tiny })).Valid);
        Assert.Equal(EnvelopeError.NonceStoreError, (await PteriEnvelope.VerifyAsync(Make(), new VerifyEnvelopeOptions { Now = T0, NonceStore = tiny })).Reason);
        Assert.Equal("NONCE_STORE_ERROR", EnvelopeError.NonceStoreError.Code());
    }
}
