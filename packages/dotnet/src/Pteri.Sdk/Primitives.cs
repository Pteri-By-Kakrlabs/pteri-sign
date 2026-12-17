using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Pteri.Sdk;

/// <summary>Hashing, randomness and Ed25519. SHA/HMAC come from .NET; PBKDF2 and Ed25519 from BouncyCastle.</summary>
internal static class Primitives
{
    internal static byte[] RandomBytes(int length)
    {
        var buffer = new byte[length];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(buffer);
        return buffer;
    }

    internal static byte[] Sha256(byte[] data)
    {
        using var sha = SHA256.Create();
        return sha.ComputeHash(data);
    }

    internal static byte[] HmacSha512(byte[] key, byte[] data)
    {
        using var hmac = new HMACSHA512(key);
        return hmac.ComputeHash(data);
    }

    internal static byte[] Pbkdf2Sha512(byte[] password, byte[] salt, int iterations, int length)
    {
        var gen = new Pkcs5S2ParametersGenerator(new Sha512Digest());
        gen.Init(password, salt, iterations);
        return ((KeyParameter)gen.GenerateDerivedMacParameters(length * 8)).GetKey();
    }

    internal static byte[] Ed25519PublicKey(byte[] privateKey) =>
        new Ed25519PrivateKeyParameters(privateKey, 0).GeneratePublicKey().GetEncoded();

    internal static byte[] Ed25519Sign(Ed25519PrivateKeyParameters key, byte[] message)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, key);
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
    }

    /// <summary>Never throws.</summary>
    internal static bool Ed25519Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        try
        {
            var verifier = new Ed25519Signer();
            verifier.Init(false, new Ed25519PublicKeyParameters(publicKey, 0));
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(signature);
        }
        catch
        {
            return false;
        }
    }
}
