using System;
using System.Text;
using System.Text.RegularExpressions;

namespace Pteri.Sdk;

/// <summary>Hex and base64url helpers that match the other Pteri SDKs exactly.</summary>
public static class PteriEncoding
{
    // \z, not $: in .NET "$" also matches before a trailing "\n", unlike JavaScript.
    private static readonly Regex HexRe = new(@"^[0-9a-fA-F]*\z", RegexOptions.CultureInvariant);
    private static readonly Regex B64UrlRe = new(@"^[A-Za-z0-9_-]*\z", RegexOptions.CultureInvariant);
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);

    /// <summary>UTF-8 bytes. Unpaired surrogates become U+FFFD, as in JavaScript.</summary>
    public static byte[] Utf8Bytes(string text) => Utf8.GetBytes(text);

    /// <summary>Decode hex. Throws <see cref="ArgumentException"/> on bad input or the wrong length (in bytes).</summary>
    public static byte[] HexToBytes(string hex, int? length = null, string name = "value")
    {
        if (hex is null || hex.Length % 2 != 0 || !HexRe.IsMatch(hex) || (length is int n && hex.Length != n * 2))
        {
            throw new ArgumentException(length is int m ? $"{name} must be {m} bytes of hex" : $"{name} must be hex", name);
        }
        var output = new byte[hex.Length / 2];
        for (var i = 0; i < output.Length; i++)
        {
            output[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        }
        return output;
    }

    /// <summary>Lower-case hex.</summary>
    public static string BytesToHex(byte[] bytes)
    {
        var sb = new StringBuilder(bytes.Length * 2);
        foreach (var b in bytes) sb.Append(b.ToString("x2"));
        return sb.ToString();
    }

    /// <summary>Base64url without padding.</summary>
    public static string BytesToBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Strict base64url decode. Returns null on invalid input. Up to two trailing "=" are tolerated.</summary>
    public static byte[]? Base64UrlToBytes(string? text)
    {
        if (text is null) return null;
        var s = text;
        if (s.EndsWith("==", StringComparison.Ordinal)) s = s.Substring(0, s.Length - 2);
        else if (s.EndsWith("=", StringComparison.Ordinal)) s = s.Substring(0, s.Length - 1);
        if (!B64UrlRe.IsMatch(s) || s.Length % 4 == 1) return null;
        try
        {
            var b64 = s.Replace('-', '+').Replace('_', '/') + new string('=', (4 - s.Length % 4) % 4);
            return Convert.FromBase64String(b64);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    internal static byte[] Concat(params byte[][] parts)
    {
        var total = 0;
        foreach (var p in parts) total += p.Length;
        var output = new byte[total];
        var o = 0;
        foreach (var p in parts)
        {
            Buffer.BlockCopy(p, 0, output, o, p.Length);
            o += p.Length;
        }
        return output;
    }

    internal static string BytesToBits(byte[] bytes)
    {
        var sb = new StringBuilder(bytes.Length * 8);
        foreach (var b in bytes) sb.Append(Convert.ToString(b, 2).PadLeft(8, '0'));
        return sb.ToString();
    }

    /// <summary>
    /// JSON string literal exactly as ECMAScript <c>JSON.stringify</c> writes it: escapes
    /// <c>"</c>, <c>\</c> and control characters (short forms where they exist, otherwise
    /// lower-case <c>\u00xx</c>), escapes unpaired surrogates, and leaves everything else literal.
    /// </summary>
    public static string JsonStringLiteral(string s)
    {
        var b = new StringBuilder(s.Length + 2);
        b.Append('"');
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            switch (c)
            {
                case '"': b.Append("\\\""); break;
                case '\\': b.Append("\\\\"); break;
                case '\b': b.Append("\\b"); break;
                case '\f': b.Append("\\f"); break;
                case '\n': b.Append("\\n"); break;
                case '\r': b.Append("\\r"); break;
                case '\t': b.Append("\\t"); break;
                default:
                    if (c < 0x20)
                    {
                        b.Append("\\u").Append(((int)c).ToString("x4"));
                    }
                    else if (char.IsHighSurrogate(c))
                    {
                        if (i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
                        {
                            b.Append(c).Append(s[i + 1]);
                            i++;
                        }
                        else
                        {
                            b.Append("\\u").Append(((int)c).ToString("x4"));
                        }
                    }
                    else if (char.IsLowSurrogate(c))
                    {
                        b.Append("\\u").Append(((int)c).ToString("x4"));
                    }
                    else
                    {
                        b.Append(c);
                    }
                    break;
            }
        }
        b.Append('"');
        return b.ToString();
    }
}
