// Ed25519 keys, addresses and the Pteri signature format.
//
//   address   = "pt" + hex(SHA-256(publicKey))[0..40]
//   digest    = SHA-256(utf8(prefix) || message bytes)
//   signature = base64url(publicKey[32] || Ed25519(privateKey, digest)[64])
using System;
using System.Text.RegularExpressions;

namespace Pteri.Sdk;

/// <summary>A key pair without a seed phrase.</summary>
public class Wallet : IEquatable<Wallet>
{
    public Wallet(string privateKey, string publicKey, string address)
    {
        PrivateKey = privateKey;
        PublicKey = publicKey;
        Address = address;
    }

    /// <summary>Hex, 32 bytes. Keep secret.</summary>
    public string PrivateKey { get; }

    /// <summary>Hex, 32 bytes.</summary>
    public string PublicKey { get; }

    /// <summary>"pt" + 40 hex chars.</summary>
    public string Address { get; }

    public virtual bool Equals(Wallet? other) =>
        other is not null && other.GetType() == GetType() &&
        other.PrivateKey == PrivateKey && other.PublicKey == PublicKey && other.Address == Address;

    public override bool Equals(object? obj) => Equals(obj as Wallet);

    public override int GetHashCode() => Address.GetHashCode();

    public override string ToString() => $"Wallet({Address})";
}

/// <summary>A wallet derived from a seed phrase.</summary>
public sealed class MnemonicWallet : Wallet
{
    public MnemonicWallet(string privateKey, string publicKey, string address, string path)
        : base(privateKey, publicKey, address) => Path = path;

    /// <summary>Derivation path, e.g. m/44'/7337'/0'/0'/0'</summary>
    public string Path { get; }

    public override bool Equals(Wallet? other) => base.Equals(other) && ((MnemonicWallet)other!).Path == Path;

    public override int GetHashCode() => base.GetHashCode();
}

/// <summary>Options for deriving a wallet from a seed phrase.</summary>
public sealed class DerivationOptions
{
    /// <summary>BIP39 passphrase ("25th word"). A different passphrase gives a completely different wallet.</summary>
    public string Passphrase { get; set; } = "";

    /// <summary>Hardened account index. Default 0.</summary>
    public int Account { get; set; }

    /// <summary>Hardened address index. Default 0.</summary>
    public int Index { get; set; }
}

/// <summary>Wallets, signing and verification. Byte-compatible with the JS and Dart SDKs.</summary>
public static class PteriCrypto
{
    /// <summary>Pteri's SLIP-0044 coin type, used in m/44'/7337'/account'/0'/index'. Frozen permanently.</summary>
    public const int CoinType = 7337;

    /// <summary>Domain separation for plain messages.</summary>
    public const string MessagePrefix = "Pteri Signed Message:\n";

    /// <summary>Domain separation for envelopes. A plain message signature is never a valid envelope signature.</summary>
    public const string EnvelopePrefix = "Pteri Signed Envelope:\n";

    public const string AddressPrefix = "pt";
    public const int SignatureBytes = 96;

    private static readonly Regex AddressRe = new(@"^pt[0-9a-f]{40}\z", RegexOptions.CultureInvariant);

    // ── seed phrases ──────────────────────────────────────

    public static string GenerateMnemonic(int words = 24) => Bip39.Generate(words);

    public static bool IsValidMnemonic(string mnemonic) => Bip39.IsValid(mnemonic);

    /// <summary>Derive a raw 32-byte private key from a seed phrase. Throws on an invalid phrase.</summary>
    public static byte[] PrivateKeyFromMnemonic(string mnemonic, DerivationOptions? options, out string path)
    {
        options ??= new DerivationOptions();
        var m = Bip39.Normalize(mnemonic ?? throw new ArgumentNullException(nameof(mnemonic)));
        if (Bip39.ToEntropy(m) is null) throw new ArgumentException("Invalid BIP39 mnemonic (bad word or checksum)", nameof(mnemonic));
        var indices = new[] { 44, CoinType, options.Account, 0, options.Index };
        var seed = Bip39.ToSeed(m, options.Passphrase);
        try
        {
            path = "m/" + string.Join("/", Array.ConvertAll(indices, i => i + "'"));
            return Slip10.DeriveEd25519(seed, indices);
        }
        finally
        {
            Array.Clear(seed, 0, seed.Length);
        }
    }

    /// <summary>Deterministically derive a wallet from a seed phrase (+ optional passphrase, account, index).</summary>
    public static MnemonicWallet WalletFromMnemonic(string mnemonic, DerivationOptions? options = null)
    {
        var priv = PrivateKeyFromMnemonic(mnemonic, options, out var path);
        var w = WalletFromPrivateKey(priv);
        return new MnemonicWallet(w.PrivateKey, w.PublicKey, w.Address, path);
    }

    // ── keys and addresses ────────────────────────────────

    /// <summary>New wallet from fresh randomness, with no seed phrase.</summary>
    public static Wallet GenerateWallet() => WalletFromPrivateKey(Primitives.RandomBytes(32));

    public static Wallet WalletFromPrivateKey(string privateKeyHex) =>
        WalletFromPrivateKey(PteriEncoding.HexToBytes(privateKeyHex, 32, "privateKey"));

    public static Wallet WalletFromPrivateKey(byte[] privateKey)
    {
        CheckPrivateKey(privateKey);
        var pub = Primitives.Ed25519PublicKey(privateKey);
        return new Wallet(PteriEncoding.BytesToHex(privateKey), PteriEncoding.BytesToHex(pub), AddressFromPublicKey(pub));
    }

    public static bool IsAddress(string? value) => value is not null && AddressRe.IsMatch(value);

    public static string AddressFromPublicKey(string publicKeyHex) =>
        AddressFromPublicKey(PteriEncoding.HexToBytes(publicKeyHex, 32, "publicKey"));

    /// <summary>Address = "pt" + first 20 bytes of SHA-256(publicKey), hex.</summary>
    public static string AddressFromPublicKey(byte[] publicKey)
    {
        if (publicKey is null || publicKey.Length != 32) throw new ArgumentException("publicKey must be 32 bytes", nameof(publicKey));
        return AddressPrefix + PteriEncoding.BytesToHex(Primitives.Sha256(publicKey)).Substring(0, 40);
    }

    // ── sign and verify ───────────────────────────────────

    /// <summary>Sign a message. Returns a 128-char base64url signature that embeds the public key.</summary>
    public static string SignMessage(string privateKeyHex, string message) =>
        SignMessage(PteriEncoding.HexToBytes(privateKeyHex, 32, "privateKey"), PteriEncoding.Utf8Bytes(message));

    public static string SignMessage(byte[] privateKey, byte[] message)
    {
        CheckPrivateKey(privateKey);
        using var signer = PteriSigner.FromPrivateKey(privateKey);
        return signer.SignMessage(message);
    }

    /// <summary>Verify a message against an address (Litecoin verifymessage style). Never throws.</summary>
    public static bool VerifyMessage(string? address, string? message, string? signature) =>
        message is not null && VerifyWithPrefix(MessagePrefix, address, PteriEncoding.Utf8Bytes(message), signature);

    public static bool VerifyMessage(string? address, byte[]? message, string? signature) =>
        message is not null && VerifyWithPrefix(MessagePrefix, address, message, signature);

    /// <summary>Address of the key embedded in a signature, without verifying it. Null if malformed.</summary>
    public static string? SignerAddress(string? signature)
    {
        var parsed = ParseSignature(signature);
        return parsed is null ? null : AddressFromPublicKey(parsed.Value.PublicKey);
    }

    /// <summary>Split a signature into its embedded public key and raw Ed25519 signature. Null if malformed.</summary>
    public static (byte[] PublicKey, byte[] Signature)? ParseSignature(string? signature)
    {
        var bytes = PteriEncoding.Base64UrlToBytes(signature);
        if (bytes is null || bytes.Length != SignatureBytes) return null;
        var pub = new byte[32];
        var sig = new byte[64];
        Buffer.BlockCopy(bytes, 0, pub, 0, 32);
        Buffer.BlockCopy(bytes, 32, sig, 0, 64);
        return (pub, sig);
    }

    internal static byte[] Digest(string prefix, byte[] message) =>
        Primitives.Sha256(PteriEncoding.Concat(PteriEncoding.Utf8Bytes(prefix), message));

    internal static bool VerifyWithPrefix(string prefix, string? address, byte[] message, string? signature)
    {
        try
        {
            if (address is null) return false;
            var parsed = ParseSignature(signature);
            if (parsed is null) return false;
            var (pub, sig) = parsed.Value;
            if (AddressFromPublicKey(pub) != address.ToLowerInvariant()) return false;
            return Primitives.Ed25519Verify(pub, Digest(prefix, message), sig);
        }
        catch
        {
            return false;
        }
    }

    internal static void CheckPrivateKey(byte[] privateKey)
    {
        if (privateKey is null || privateKey.Length != 32) throw new ArgumentException("privateKey must be 32 bytes", nameof(privateKey));
    }
}
