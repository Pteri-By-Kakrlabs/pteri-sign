// BIP39 seed phrases: entropy <-> words, and words (+ passphrase) -> 64-byte seed.
// https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace Pteri.Sdk;

/// <summary>BIP39 English seed phrases.</summary>
public static class Bip39
{
    private static readonly Regex Whitespace = new(@"\s+", RegexOptions.CultureInvariant);
    private static readonly int[] ValidLengths = { 12, 15, 18, 21, 24 };
    private static readonly Dictionary<string, int> WordIndex = BuildIndex();

    private static Dictionary<string, int> BuildIndex()
    {
        // Fail fast if the vendored wordlist was ever edited.
        var words = Wordlist.English;
        var hash = PteriEncoding.BytesToHex(Primitives.Sha256(PteriEncoding.Utf8Bytes(string.Join("\n", words) + "\n")));
        if (words.Length != 2048 || hash != Wordlist.Sha256Hex)
        {
            throw new InvalidOperationException("BIP39 wordlist integrity check failed");
        }
        var index = new Dictionary<string, int>(2048, StringComparer.Ordinal);
        for (var i = 0; i < words.Length; i++) index[words[i]] = i;
        return index;
    }

    /// <summary>NFKD, trim, lower-case, single spaces.</summary>
    public static string Normalize(string mnemonic) =>
        string.Join(" ", Whitespace.Split(Nfkd(mnemonic).Trim().ToLowerInvariant()));

    /// <summary>NFKD. ASCII is returned as-is (it is already NFKD), so the common case works even with InvariantGlobalization.</summary>
    internal static string Nfkd(string s)
    {
        foreach (var c in s)
        {
            // The UTF-8 round trip replaces unpaired surrogates with U+FFFD, as the other SDKs do; Normalize would throw.
            if (c > 0x7f) return Encoding.UTF8.GetString(PteriEncoding.Utf8Bytes(s)).Normalize(NormalizationForm.FormKD);
        }
        return s;
    }

    /// <summary>New random seed phrase: 24 words (256-bit) by default, or 12 (128-bit).</summary>
    public static string Generate(int words = 24)
    {
        if (words != 12 && words != 24) throw new ArgumentOutOfRangeException(nameof(words), "words must be 12 or 24");
        return FromEntropy(Primitives.RandomBytes(words == 12 ? 16 : 32));
    }

    /// <summary>Entropy (16, 20, 24, 28 or 32 bytes) to words.</summary>
    public static string FromEntropy(byte[] entropy)
    {
        if (entropy is null || entropy.Length < 16 || entropy.Length > 32 || entropy.Length % 4 != 0)
        {
            throw new ArgumentException("Entropy must be 16, 20, 24, 28 or 32 bytes", nameof(entropy));
        }
        var csBits = entropy.Length / 4;
        var bits = PteriEncoding.BytesToBits(entropy) + PteriEncoding.BytesToBits(Primitives.Sha256(entropy)).Substring(0, csBits);
        var words = new List<string>();
        for (var i = 0; i < bits.Length; i += 11)
        {
            words.Add(Wordlist.English[Convert.ToInt32(bits.Substring(i, 11), 2)]);
        }
        return string.Join(" ", words);
    }

    /// <summary>Words to entropy. Null if a word is unknown or the checksum is wrong.</summary>
    public static byte[]? ToEntropy(string mnemonic)
    {
        var words = Normalize(mnemonic).Split(' ');
        if (!ValidLengths.Contains(words.Length)) return null;
        var bits = new StringBuilder(words.Length * 11);
        foreach (var w in words)
        {
            if (!WordIndex.TryGetValue(w, out var i)) return null;
            bits.Append(Convert.ToString(i, 2).PadLeft(11, '0'));
        }
        var all = bits.ToString();
        var csBits = words.Length / 3;
        var entBits = all.Substring(0, all.Length - csBits);
        var entropy = new byte[entBits.Length / 8];
        for (var i = 0; i < entropy.Length; i++)
        {
            entropy[i] = Convert.ToByte(entBits.Substring(i * 8, 8), 2);
        }
        var expected = PteriEncoding.BytesToBits(Primitives.Sha256(entropy)).Substring(0, csBits);
        return expected == all.Substring(all.Length - csBits) ? entropy : null;
    }

    /// <summary>True if every word is in the BIP39 English list and the checksum matches.</summary>
    public static bool IsValid(string mnemonic) => mnemonic is not null && ToEntropy(mnemonic) is not null;

    /// <summary>Mnemonic + optional passphrase to 64-byte seed (PBKDF2-HMAC-SHA512, 2048 rounds). Does not check the checksum.</summary>
    public static byte[] ToSeed(string mnemonic, string passphrase = "") =>
        Primitives.Pbkdf2Sha512(
            PteriEncoding.Utf8Bytes(Normalize(mnemonic)),
            PteriEncoding.Utf8Bytes("mnemonic" + Nfkd(passphrase ?? "")),
            2048,
            64);
}
