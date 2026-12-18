// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace NCode.Jose.EdDsa.Math;

// ADR-1704 records the Barrett reduction and the zeroing of its limbs.
/// <summary>
/// Arithmetic on scalars modulo the Ed25519 group order <c>L = 2^252 + 27742317777372353535851937790883648493</c>.
/// Inputs and outputs are 32-byte little-endian encodings. Reduction is Barrett reduction over 64-bit limbs: a fixed
/// sequence of limb multiplications and subtractions, then one constant-time conditional subtraction of <c>L</c>, so
/// neither its branches nor its memory accesses depend on the value, and the limbs of every intermediate value are
/// zeroed after use. Clean-room implementation of the scalar field defined by RFC 8032 §5.1.
/// </summary>
internal static class Sc25519
{
    // L as four 64-bit little-endian limbs.
    private const ulong L0 = 0x5812631A5CF5D3EDUL;
    private const ulong L1 = 0x14DEF9DEA2F79CD6UL;
    private const ulong L2 = 0x0000000000000000UL;
    private const ulong L3 = 0x1000000000000000UL;

    private const MethodImplOptions Opt =
        MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization;

    /// <summary>
    /// Gets the group order <c>L</c> as four 64-bit little-endian limbs.
    /// </summary>
    private static ReadOnlySpan<ulong> OrderLimbs => [L0, L1, L2, L3];

    /// <summary>
    /// Gets the Barrett constant <c>floor(2^512 / L)</c>, a 260-bit value, as five 64-bit little-endian limbs.
    /// </summary>
    private static ReadOnlySpan<ulong> BarrettLimbs =>
        [
            0xED9CE5A30A2C131BUL,
            0x2106215D086329A7UL,
            0xFFFFFFFFFFFFFFEBUL,
            0xFFFFFFFFFFFFFFFFUL,
            0x000000000000000FUL,
        ];

    /// <summary>
    /// Reduces a 64-byte little-endian value modulo <c>L</c> into a 32-byte little-endian scalar, in constant time.
    /// </summary>
    /// <param name="wide">The 64-byte little-endian value, which may be secret.</param>
    /// <param name="result">The 32 bytes that receive the reduced scalar.</param>
    public static void Reduce(ReadOnlySpan<byte> wide, Span<byte> result)
    {
        Span<ulong> x = stackalloc ulong[8];
        Span<ulong> r = stackalloc ulong[4];
        LoadLittleEndian(wide, x);
        ReduceWide(x, r);
        StoreLittleEndian(r, result);
        ZeroLimbs(x);
        ZeroLimbs(r);
    }

    /// <summary>
    /// Computes <c>(a * b + c) mod L</c> for 32-byte little-endian scalars, in constant time.
    /// </summary>
    /// <param name="a">The first factor, which may be secret.</param>
    /// <param name="b">The second factor, which may be secret.</param>
    /// <param name="c">The addend, which may be secret.</param>
    /// <param name="result">The 32 bytes that receive the reduced scalar.</param>
    public static void MulAdd(
        ReadOnlySpan<byte> a,
        ReadOnlySpan<byte> b,
        ReadOnlySpan<byte> c,
        Span<byte> result
    )
    {
        Span<ulong> al = stackalloc ulong[4];
        Span<ulong> bl = stackalloc ulong[4];
        Span<ulong> cl = stackalloc ulong[4];
        Span<ulong> product = stackalloc ulong[8];
        Span<ulong> r = stackalloc ulong[4];
        LoadLittleEndian(a, al);
        LoadLittleEndian(b, bl);
        LoadLittleEndian(c, cl);

        // product = a * b + c, which is below 2^512. The carry of c runs through every upper limb, so the number of
        // additions doesn't depend on the values.
        Multiply(al, bl, product);
        ulong carry = 0;
        for (var i = 0; i < 4; i++)
        {
            var t = (UInt128)product[i] + cl[i] + carry;
            product[i] = (ulong)t;
            carry = (ulong)(t >> 64);
        }

        for (var i = 4; i < 8; i++)
        {
            var t = (UInt128)product[i] + carry;
            product[i] = (ulong)t;
            carry = (ulong)(t >> 64);
        }

        ReduceWide(product, r);
        StoreLittleEndian(r, result);
        ZeroLimbs(al);
        ZeroLimbs(bl);
        ZeroLimbs(cl);
        ZeroLimbs(product);
        ZeroLimbs(r);
    }

    /// <summary>Returns <c>true</c> when the 32-byte little-endian scalar is canonically reduced (strictly below
    /// <c>L</c>). Used to reject malleable/non-canonical signature <c>S</c> values; operates on public data.</summary>
    [MethodImpl(Opt)]
    public static bool IsCanonical(ReadOnlySpan<byte> scalar)
    {
        Span<ulong> r = stackalloc ulong[4];
        LoadLittleEndian(scalar, r);
        if (r[3] != L3)
        {
            return r[3] < L3;
        }

        if (r[2] != L2)
        {
            return r[2] < L2;
        }

        if (r[1] != L1)
        {
            return r[1] < L1;
        }

        return r[0] < L0;
    }

    /// <summary>
    /// Reduces a 512-bit value of eight little-endian limbs modulo <c>L</c> by Barrett reduction, as
    /// Algorithm 14.42 of the Handbook of Applied Cryptography gives it for base <c>2^64</c> and a four-limb modulus.
    /// The quotient estimate <c>q = floor(floor(x / 2^192) * floor(2^512 / L) / 2^320)</c> is at most one below
    /// <c>floor(x / L)</c>: <c>floor(2^512 / L)</c> falls short of <c>2^512 / L</c> by less than 0.23, and dropping
    /// <c>x</c>'s low 192 bits by less than <c>2^-60</c>, so <c>q</c> falls short of <c>x / L</c> by less than 1. Then
    /// <c>x - q * L</c> lies below <c>2L &lt; 2^254</c>, and one conditional subtraction of <c>L</c> finishes the
    /// reduction. Every loop runs a fixed number of times, and no branch or memory index depends on the value.
    /// </summary>
    /// <param name="x">The eight limbs of the value, least significant first, which may be secret.</param>
    /// <param name="r">The four limbs that receive the reduced value.</param>
    private static void ReduceWide(ReadOnlySpan<ulong> x, Span<ulong> r)
    {
        Span<ulong> estimate = stackalloc ulong[10];
        Span<ulong> multiple = stackalloc ulong[9];
        var high = x[3..];
        var barrett = BarrettLimbs;
        Multiply(high, barrett, estimate);
        var quotient = estimate[5..];
        var order = OrderLimbs;
        Multiply(quotient, order, multiple);

        // x - q * L lies below 2^256, so the low four limbs of x and q * L give it whole: the borrow out of the fourth
        // limb is dropped, since the difference modulo 2^256 is the difference itself.
        ulong borrow = 0;
        for (var i = 0; i < 4; i++)
        {
            borrow = SubLimb(x[i], multiple[i], borrow, out var difference);
            r[i] = difference;
        }

        ConditionalSubtractL(r);
        ZeroLimbs(estimate);
        ZeroLimbs(multiple);
    }

    /// <summary>
    /// Writes the full product of two little-endian multi-limb numbers into <paramref name="product"/>, with a fixed
    /// number of limb multiplications.
    /// </summary>
    /// <param name="a">The limbs of the first factor, least significant first.</param>
    /// <param name="b">The limbs of the second factor, least significant first.</param>
    /// <param name="product">The <c>a.Length + b.Length</c> limbs that receive the product.</param>
    private static void Multiply(ReadOnlySpan<ulong> a, ReadOnlySpan<ulong> b, Span<ulong> product)
    {
        product.Clear();
        for (var i = 0; i < a.Length; i++)
        {
            ulong carry = 0;
            for (var j = 0; j < b.Length; j++)
            {
                var t = ((UInt128)a[i] * b[j]) + product[i + j] + carry;
                product[i + j] = (ulong)t;
                carry = (ulong)(t >> 64);
            }

            product[i + b.Length] = carry;
        }
    }

    /// <summary>
    /// Subtracts <c>L</c> from <paramref name="r"/> when <c>r &gt;= L</c>, in constant time: it selects <c>r - L</c> or
    /// <c>r</c> through a borrow-derived mask, and zeroes the limbs of <c>r - L</c>, which hold the secret value.
    /// </summary>
    /// <param name="r">The four limbs of a value below <c>2L</c>, reduced in place.</param>
    [MethodImpl(Opt)]
    private static void ConditionalSubtractL(Span<ulong> r)
    {
        Span<ulong> diff = stackalloc ulong[4];
        ulong borrow = 0;
        borrow = SubLimb(r[0], L0, borrow, out diff[0]);
        borrow = SubLimb(r[1], L1, borrow, out diff[1]);
        borrow = SubLimb(r[2], L2, borrow, out diff[2]);
        borrow = SubLimb(r[3], L3, borrow, out diff[3]);

        // borrow == 0 means r >= L, so select the difference; otherwise keep r.
        var mask = borrow - 1; // 0xFFFF... when borrow==0, 0 when borrow==1
        r[0] ^= mask & (r[0] ^ diff[0]);
        r[1] ^= mask & (r[1] ^ diff[1]);
        r[2] ^= mask & (r[2] ^ diff[2]);
        r[3] ^= mask & (r[3] ^ diff[3]);
        ZeroLimbs(diff);
    }

    [MethodImpl(Opt)]
    private static ulong SubLimb(ulong a, ulong b, ulong borrowIn, out ulong result)
    {
        var t = (UInt128)a - b - borrowIn;
        result = (ulong)t;
        return (ulong)(t >> 64) & 1; // borrow out
    }

    /// <summary>
    /// Zeroes limbs that held a secret value, through a call the compiler doesn't remove.
    /// </summary>
    /// <param name="limbs">The limbs to zero.</param>
    private static void ZeroLimbs(Span<ulong> limbs)
    {
        var bytes = MemoryMarshal.AsBytes(limbs);
        CryptographicOperations.ZeroMemory(bytes);
    }

    [MethodImpl(Opt)]
    private static void LoadLittleEndian(ReadOnlySpan<byte> bytes, Span<ulong> limbs)
    {
        var src = MemoryMarshal.Cast<byte, ulong>(bytes);
        if (BitConverter.IsLittleEndian)
        {
            src.CopyTo(limbs);
        }
        else
        {
            for (var i = 0; i < limbs.Length; i++)
            {
                limbs[i] = BinaryPrimitives.ReverseEndianness(src[i]);
            }
        }
    }

    [MethodImpl(Opt)]
    private static void StoreLittleEndian(ReadOnlySpan<ulong> limbs, Span<byte> bytes)
    {
        if (BitConverter.IsLittleEndian)
        {
            MemoryMarshal.AsBytes(limbs).CopyTo(bytes);
        }
        else
        {
            for (var i = 0; i < limbs.Length; i++)
            {
                var limbBytes = bytes.Slice(i * 8, 8);
                BinaryPrimitives.WriteUInt64LittleEndian(limbBytes, limbs[i]);
            }
        }
    }
}
