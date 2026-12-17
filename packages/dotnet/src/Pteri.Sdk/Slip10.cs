// SLIP-0010 key derivation for Ed25519 (hardened-only, as the spec requires).
// https://github.com/satoshilabs/slips/blob/master/slip-0010.md
using System;
using System.Collections.Generic;

namespace Pteri.Sdk;

public static class Slip10
{
    private const uint Hardened = 0x80000000;

    /// <summary>Derive a 32-byte Ed25519 private key from a seed along a path. Every index is hardened automatically.</summary>
    public static byte[] DeriveEd25519(byte[] seed, IEnumerable<int> path)
    {
        var i = Primitives.HmacSha512(PteriEncoding.Utf8Bytes("ed25519 seed"), seed);
        var key = Slice(i, 0, 32);
        var chain = Slice(i, 32, 32);
        foreach (var index in path)
        {
            if (index < 0) throw new ArgumentOutOfRangeException(nameof(path), $"Invalid path index: {index}");
            var n = (uint)index | Hardened;
            var idx = new[] { (byte)(n >> 24), (byte)(n >> 16), (byte)(n >> 8), (byte)n };
            i = Primitives.HmacSha512(chain, PteriEncoding.Concat(new byte[] { 0 }, key, idx));
            key = Slice(i, 0, 32);
            chain = Slice(i, 32, 32);
        }
        return key;
    }

    private static byte[] Slice(byte[] source, int offset, int length)
    {
        var output = new byte[length];
        Buffer.BlockCopy(source, offset, output, 0, length);
        return output;
    }
}
