using System.Text;
using Pteri.Sdk;
using Xunit;

namespace Pteri.Sdk.Tests;

public class CryptoTests
{
    private const string Phrase =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    // Official BIP39 vectors (trezor/python-mnemonic), passphrase "TREZOR".
    [Theory]
    [InlineData("00000000000000000000000000000000", Phrase, "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04")]
    [InlineData("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", "legal winner thank year wave sausage worth useful legal winner thank yellow", "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607")]
    [InlineData("ffffffffffffffffffffffffffffffff", "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069")]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art", "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8")]
    [InlineData("9e885d952ad362caeb4efe34a8e91bd2", "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic", "274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028")]
    public void Bip39Vectors(string entropy, string mnemonic, string seed)
    {
        Assert.Equal(mnemonic, Bip39.FromEntropy(PteriEncoding.HexToBytes(entropy)));
        Assert.True(Bip39.IsValid(mnemonic));
        Assert.Equal(entropy, PteriEncoding.BytesToHex(Bip39.ToEntropy(mnemonic)!));
        Assert.Equal(seed, PteriEncoding.BytesToHex(Bip39.ToSeed(mnemonic, "TREZOR")));
    }

    [Fact]
    public void Slip10Vector1()
    {
        var seed = PteriEncoding.HexToBytes("000102030405060708090a0b0c0d0e0f");
        Assert.Equal("2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7", PteriEncoding.BytesToHex(Slip10.DeriveEd25519(seed, Array.Empty<int>())));
        Assert.Equal("68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3", PteriEncoding.BytesToHex(Slip10.DeriveEd25519(seed, new[] { 0 })));
        Assert.Equal("b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2", PteriEncoding.BytesToHex(Slip10.DeriveEd25519(seed, new[] { 0, 1 })));
        Assert.Throws<ArgumentOutOfRangeException>(() => Slip10.DeriveEd25519(seed, new[] { -1 }));
    }

    [Fact]
    public void SeedPhrases()
    {
        Assert.Equal(24, PteriCrypto.GenerateMnemonic().Split(' ').Length);
        Assert.Equal(12, PteriCrypto.GenerateMnemonic(12).Split(' ').Length);
        Assert.True(PteriCrypto.IsValidMnemonic(PteriCrypto.GenerateMnemonic()));
        Assert.False(PteriCrypto.IsValidMnemonic("hello world"));
        Assert.Throws<ArgumentException>(() => PteriCrypto.WalletFromMnemonic(Phrase.Replace("about", "abandon")));

        var a = PteriCrypto.WalletFromMnemonic(Phrase);
        var b = PteriCrypto.WalletFromMnemonic("  " + Phrase.ToUpperInvariant().Replace(" ", "   "));
        Assert.Equal(a, b);
        Assert.Equal("m/44'/7337'/0'/0'/0'", a.Path);
        Assert.NotEqual(a.Address, PteriCrypto.WalletFromMnemonic(Phrase, new DerivationOptions { Passphrase = "x" }).Address);
        Assert.NotEqual(a.Address, PteriCrypto.WalletFromMnemonic(Phrase, new DerivationOptions { Account = 1 }).Address);
        Assert.NotEqual(a.Address, PteriCrypto.WalletFromMnemonic(Phrase, new DerivationOptions { Index = 1 }).Address);
    }

    [Fact]
    public void SignVerifyAndTampering()
    {
        var alice = PteriCrypto.GenerateWallet();
        var bob = PteriCrypto.GenerateWallet();
        Assert.Matches("^pt[0-9a-f]{40}$", alice.Address);
        Assert.Equal(alice, PteriCrypto.WalletFromPrivateKey(alice.PrivateKey));

        var sig = PteriCrypto.SignMessage(alice.PrivateKey, "pay 1");
        Assert.Equal(sig, PteriCrypto.SignMessage(alice.PrivateKey, "pay 1"));
        Assert.True(PteriCrypto.VerifyMessage(alice.Address.ToUpperInvariant(), "pay 1", sig));
        Assert.Equal(alice.Address, PteriCrypto.SignerAddress(sig));
        Assert.False(PteriCrypto.VerifyMessage(alice.Address, "pay 100", sig));
        Assert.False(PteriCrypto.VerifyMessage(bob.Address, "pay 1", sig));

        var bytes = PteriEncoding.Base64UrlToBytes(sig)!;
        var swapped = (byte[])bytes.Clone();
        Buffer.BlockCopy(PteriEncoding.HexToBytes(bob.PublicKey), 0, swapped, 0, 32);
        Assert.False(PteriCrypto.VerifyMessage(bob.Address, "pay 1", PteriEncoding.BytesToBase64Url(swapped)));
        var flipped = (byte[])bytes.Clone();
        flipped[95] ^= 1;
        Assert.False(PteriCrypto.VerifyMessage(alice.Address, "pay 1", PteriEncoding.BytesToBase64Url(flipped)));
    }

    [Fact]
    public void StringAndUtf8BytesSignTheSame()
    {
        var w = PteriCrypto.GenerateWallet();
        const string m = "ünïcödé ✓ 日本語";
        Assert.Equal(
            PteriCrypto.SignMessage(w.PrivateKey, m),
            PteriCrypto.SignMessage(PteriEncoding.HexToBytes(w.PrivateKey), Encoding.UTF8.GetBytes(m)));
    }

    [Fact]
    public void NeverThrowsOnGarbage()
    {
        var w = PteriCrypto.GenerateWallet();
        Assert.False(PteriCrypto.VerifyMessage(w.Address, "m", "junk"));
        Assert.False(PteriCrypto.VerifyMessage("", "", ""));
        Assert.False(PteriCrypto.VerifyMessage(null, (string?)null, null));
        Assert.False(PteriCrypto.VerifyMessage(w.Address, "m", new string('!', 128)));
        Assert.Null(PteriCrypto.SignerAddress("junk"));
        Assert.Throws<ArgumentException>(() => PteriCrypto.SignMessage("abc", "x"));
    }

    [Fact]
    public void SignerHidesKeyAndMatches()
    {
        var w = PteriCrypto.GenerateWallet();
        using var s = PteriSigner.FromPrivateKey(w.PrivateKey);
        Assert.Equal(w.Address, s.Address);
        Assert.Equal(w.PublicKey, s.PublicKey);
        Assert.Equal(PteriCrypto.SignMessage(w.PrivateKey, "x"), s.SignMessage("x"));
        Assert.DoesNotContain(w.PrivateKey, s.ToString());

        using var m = PteriSigner.FromMnemonic(Phrase, new DerivationOptions { Index = 3 });
        Assert.Equal("m/44'/7337'/0'/0'/3'", m.Path);

        var disposed = PteriSigner.Generate();
        disposed.Dispose();
        Assert.Throws<ObjectDisposedException>(() => disposed.SignMessage("x"));
    }

    [Theory]
    [InlineData("plain", "\"plain\"")]
    [InlineData("q\"b\\s/", "\"q\\\"b\\\\s/\"")]
    [InlineData("\b\f\n\r\t\u0000\u001f\u007f", "\"\\b\\f\\n\\r\\t\\u0000\\u001f\u007f\"")]
    [InlineData("\u2028 ✓ 🔑", "\"\u2028 ✓ 🔑\"")]
    public void JsonStringLiteralMatchesJsonStringify(string input, string expected)
    {
        Assert.Equal(expected, PteriEncoding.JsonStringLiteral(input));
    }

    [Fact]
    public void JsonStringLiteralEscapesLoneSurrogates()
    {
        // Kept out of [InlineData]: test runners can't serialize invalid UTF-16.
        Assert.Equal("\"lone \\ud800 x \\udc00\"", PteriEncoding.JsonStringLiteral("lone \ud800 x \udc00"));
    }

    [Fact]
    public void InvalidUnicodeMatchesTheOtherSdksInsteadOfThrowing()
    {
        Assert.False(PteriCrypto.IsValidMnemonic("\ud800"));
        Assert.Equal(
            PteriCrypto.WalletFromMnemonic(Phrase, new DerivationOptions { Passphrase = "\ufffd" }).Address,
            PteriCrypto.WalletFromMnemonic(Phrase, new DerivationOptions { Passphrase = "\ud800" }).Address);
    }
}
