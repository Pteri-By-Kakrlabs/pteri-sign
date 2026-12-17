using System;
using Org.BouncyCastle.Crypto.Parameters;

namespace Pteri.Sdk;

/// <summary>
/// A signing identity. The private key stays inside the signer and is never exposed by its API,
/// so pass a signer around instead of private-key strings. Dispose it when done.
/// </summary>
/// <example>
/// <code>
/// using var signer = PteriSigner.FromMnemonic(phrase);
/// var sig = signer.SignMessage("I approve invoice #42");
/// </code>
/// </example>
public sealed class PteriSigner : IDisposable
{
    private readonly byte[] _privateKey;
    private readonly byte[] _publicKey;
    private readonly Ed25519PrivateKeyParameters _key;
    private bool _disposed;

    private PteriSigner(byte[] privateKey, string? path)
    {
        PteriCrypto.CheckPrivateKey(privateKey);
        _privateKey = (byte[])privateKey.Clone();
        _key = new Ed25519PrivateKeyParameters(_privateKey, 0);
        _publicKey = _key.GeneratePublicKey().GetEncoded();
        Address = PteriCrypto.AddressFromPublicKey(_publicKey);
        Path = path;
    }

    /// <summary>"pt" + 40 hex chars.</summary>
    public string Address { get; }

    /// <summary>Derivation path, if created from a seed phrase.</summary>
    public string? Path { get; }

    /// <summary>Hex-encoded 32-byte public key.</summary>
    public string PublicKey => PteriEncoding.BytesToHex(_publicKey);

    public static PteriSigner FromPrivateKey(string privateKeyHex) =>
        FromPrivateKey(PteriEncoding.HexToBytes(privateKeyHex, 32, "privateKey"));

    public static PteriSigner FromPrivateKey(byte[] privateKey, string? path = null) => new(privateKey, path);

    public static PteriSigner FromMnemonic(string mnemonic, DerivationOptions? options = null)
    {
        var priv = PteriCrypto.PrivateKeyFromMnemonic(mnemonic, options, out var path);
        try
        {
            return new PteriSigner(priv, path);
        }
        finally
        {
            Array.Clear(priv, 0, priv.Length);
        }
    }

    /// <summary>A throwaway signer with a fresh random key.</summary>
    public static PteriSigner Generate()
    {
        var priv = Primitives.RandomBytes(32);
        try
        {
            return new PteriSigner(priv, null);
        }
        finally
        {
            Array.Clear(priv, 0, priv.Length);
        }
    }

    /// <summary>Sign a plain message. Same output as <see cref="PteriCrypto.SignMessage(string,string)"/>.</summary>
    public string SignMessage(string message) => SignMessage(PteriEncoding.Utf8Bytes(message));

    public string SignMessage(byte[] message) => Sign(PteriCrypto.MessagePrefix, message);

    internal string SignCanonicalEnvelope(string canonical) =>
        Sign(PteriCrypto.EnvelopePrefix, PteriEncoding.Utf8Bytes(canonical));

    private string Sign(string prefix, byte[] message)
    {
        if (_disposed) throw new ObjectDisposedException(nameof(PteriSigner));
        var sig = Primitives.Ed25519Sign(_key, PteriCrypto.Digest(prefix, message));
        return PteriEncoding.BytesToBase64Url(PteriEncoding.Concat(_publicKey, sig));
    }

    public override string ToString() => $"PteriSigner({Address})";

    /// <summary>Zeroes this signer's copy of the private key. BouncyCastle may keep its own copy until garbage collection.</summary>
    public void Dispose()
    {
        if (_disposed) return;
        Array.Clear(_privateKey, 0, _privateKey.Length);
        _disposed = true;
    }
}
