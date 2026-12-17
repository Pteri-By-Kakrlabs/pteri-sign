using System.Text.Json;
using Pteri.Sdk;
using Xunit;

namespace Pteri.Sdk.Tests;

/// <summary>Byte-for-byte compatibility with the JS SDK, using the shared vectors in packages/sdk/test.</summary>
public class CompatTests
{
    private static JsonElement Load(string name) =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, name))).RootElement;

    private static readonly JsonElement Vectors = Load("vectors.json");
    private static readonly JsonElement EnvelopeVectors = Load("envelope-vectors.json");

    public static IEnumerable<object[]> MnemonicCases() =>
        Vectors.GetProperty("mnemonicWallets").EnumerateArray().Select((_, i) => new object[] { i });

    public static IEnumerable<object[]> EnvelopeCases() =>
        EnvelopeVectors.GetProperty("cases").EnumerateArray().Select((_, i) => new object[] { i });

    [Fact]
    public void FrozenConstantsMatch()
    {
        Assert.Equal(Vectors.GetProperty("messagePrefix").GetString(), PteriCrypto.MessagePrefix);
        Assert.Equal(Vectors.GetProperty("coinType").GetInt32(), PteriCrypto.CoinType);
        Assert.Equal(EnvelopeVectors.GetProperty("envelopePrefix").GetString(), PteriCrypto.EnvelopePrefix);
    }

    [Theory]
    [MemberData(nameof(MnemonicCases))]
    public void MnemonicWallet(int i)
    {
        var v = Vectors.GetProperty("mnemonicWallets")[i];
        var options = new DerivationOptions
        {
            Passphrase = v.GetProperty("passphrase").GetString()!,
            Account = v.GetProperty("account").GetInt32(),
            Index = v.GetProperty("index").GetInt32(),
        };
        var w = PteriCrypto.WalletFromMnemonic(v.GetProperty("mnemonic").GetString()!, options);
        Assert.Equal(v.GetProperty("privateKey").GetString(), w.PrivateKey);
        Assert.Equal(v.GetProperty("publicKey").GetString(), w.PublicKey);
        Assert.Equal(v.GetProperty("address").GetString(), w.Address);
        Assert.Equal(v.GetProperty("path").GetString(), w.Path);

        using var signer = PteriSigner.FromMnemonic(v.GetProperty("mnemonic").GetString()!, options);
        foreach (var s in v.GetProperty("signatures").EnumerateArray())
        {
            var message = s.GetProperty("message").GetString()!;
            var expected = s.GetProperty("signature").GetString();
            Assert.Equal(expected, PteriCrypto.SignMessage(w.PrivateKey, message));
            Assert.Equal(expected, signer.SignMessage(message));
            Assert.True(PteriCrypto.VerifyMessage(w.Address, message, expected));
        }
    }

    [Fact]
    public void PrivateKeyWallets()
    {
        foreach (var v in Vectors.GetProperty("privateKeyWallets").EnumerateArray())
        {
            var w = PteriCrypto.WalletFromPrivateKey(v.GetProperty("privateKey").GetString()!);
            Assert.Equal(v.GetProperty("publicKey").GetString(), w.PublicKey);
            Assert.Equal(v.GetProperty("address").GetString(), w.Address);
            foreach (var s in v.GetProperty("signatures").EnumerateArray())
            {
                Assert.Equal(s.GetProperty("signature").GetString(), PteriCrypto.SignMessage(w.PrivateKey, s.GetProperty("message").GetString()!));
            }
        }
    }

    [Theory]
    [MemberData(nameof(EnvelopeCases))]
    public async Task EnvelopeVector(int i)
    {
        var c = EnvelopeVectors.GetProperty("cases")[i];
        var signedJson = c.GetProperty("signed").GetRawText();
        var parsed = SignedEnvelope.TryParse(signedJson);
        Assert.NotNull(parsed);
        var e = parsed!.Envelope;
        Assert.Equal(c.GetProperty("canonical").GetString(), PteriEnvelope.Canonicalize(e));

        var resigned = PteriEnvelope.Sign(c.GetProperty("privateKey").GetString()!, e.Payload, new CreateEnvelopeOptions
        {
            Nonce = e.Nonce,
            Now = e.Timestamp,
            Ttl = TimeSpan.FromMilliseconds(e.ExpiresAt - e.Timestamp),
            Audience = e.Audience,
        });
        Assert.Equal(parsed.Address, resigned.Address);
        Assert.Equal(parsed.Signature, resigned.Signature);

        var options = new VerifyEnvelopeOptions { Now = c.GetProperty("verifyAt").GetInt64(), Audience = e.Audience };
        var fromJson = await PteriEnvelope.VerifyJsonAsync(signedJson, options);
        Assert.True(fromJson.Valid, fromJson.ToString());
        Assert.Equal(parsed.Address, fromJson.Signer);

        // Our own wire format round-trips and verifies too.
        var roundTrip = await PteriEnvelope.VerifyJsonAsync(resigned.ToJson(), options);
        Assert.True(roundTrip.Valid, roundTrip.ToString());
    }

    [Fact]
    public void SwaggerExampleStillVerifies()
    {
        Assert.True(PteriCrypto.VerifyMessage(
            "ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9",
            "hello pteri",
            "aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y-rxhFeOxCox5J1prnoqVNQtB6yuZuxBnRpbLPmGyRUmePgtmV_MZtWxKLB6ocXjvyeQnPbf3g5oNofeVP1G8wG"));
    }
}
