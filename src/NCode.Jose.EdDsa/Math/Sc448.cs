// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace NCode.Jose.EdDsa.Math;

// ADR-1705 records the Barrett reduction and the zeroing of its limbs.
/// <summary>
/// Arithmetic on scalars modulo the Ed448 group order
/// <c>L = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885</c>. Scalars are 57-byte
/// little-endian encodings. Reduction is Barrett reduction over 64-bit limbs: a fixed sequence of limb multiplications
/// and subtractions, then one constant-time conditional subtraction of <c>L</c>, so neither its branches nor its memory
/// accesses depend on the value, and the limbs of every intermediate value are zeroed after use. Clean-room
/// implementation of the scalar field defined by RFC 8032 §5.2.
/// </summary>
internal static class Sc448
{
    /// <summary>
    /// The size of an encoded scalar, in bytes.
    /// </summary>
    public const int ScalarSize = 57;

    // L as seven 64-bit little-endian limbs (L occupies 446 bits).
    private const ulong L0 = 0x2378C292AB5844F3UL;
    private const ulong L1 = 0x216CC2728DC58F55UL;
    private const ulong L2 = 0xC44EDB49AED63690UL;
    private const ulong L3 = 0xFFFFFFFF7CCA23E9UL;
    private const ulong L4 = 0xFFFFFFFFFFFFFFFFUL;
    private const ulong L5 = 0xFFFFFFFFFFFFFFFFUL;
    private const ulong L6 = 0x3FFFFFFFFFFFFFFFUL;

    private const MethodImplOptions Opt =
        MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization;

    /// <summary>
    /// Gets the group order <c>L</c> as seven 64-bit little-endian limbs.
    /// </summary>
    private static ReadOnlySpan<ulong> OrderLimbs => [L0, L1, L2, L3, L4, L5, L6];

    /// <summary>
    /// Gets the Barrett constant <c>floor(2^960 / L)</c>, a 515-bit value, as nine 64-bit little-endian limbs.
    /// </summary>
    private static ReadOnlySpan<ulong> BarrettLimbs =>
        [
            0xD00AA4E7E08EDCA4UL,
            0xC873D6D54A7BB0E0UL,
            0xE933D8D723A70AADUL,
            0xBB124B65129C96FDUL,
            0x00000008335DC163UL,
            0x0000000000000000UL,
            0x0000000000000000UL,
            0x0000000000000000UL,
            0x0000000000000004UL,
        ];

    /// <summary>
    /// Reduces a 114-byte little-endian value (the SHAKE256 output) modulo <c>L</c> into a 57-byte scalar, in constant
    /// time.
    /// </summary>
    /// <param name="wide">The 114-byte little-endian value, which may be secret.</param>
    /// <param name="result">The 57 bytes that receive the reduced scalar.</param>
    public static void Reduce(ReadOnlySpan<byte> wide, Span<byte> result)
    {
        Span<byte> padded = stackalloc byte[120];
        Span<ulong> x = stackalloc ulong[15];
        Span<ulong> r = stackalloc ulong[7];
        padded.Clear();
        wide.CopyTo(padded);
        LoadLittleEndian(padded, x);
        ReduceWide(x, r);
        WriteScalar(r, result);
        CryptographicOperations.ZeroMemory(padded);
        ZeroLimbs(x);
        ZeroLimbs(r);
    }

    /// <summary>
    /// Computes <c>(a * b + c) mod L</c> for 57-byte little-endian scalars, in constant time.
    /// </summary>
    /// <param name="a">The first factor, which may be secret.</param>
    /// <param name="b">The second factor, which may be secret.</param>
    /// <param name="c">The addend, which may be secret.</param>
    /// <param name="result">The 57 bytes that receive the reduced scalar.</param>
    public static void MulAdd(
        ReadOnlySpan<byte> a,
        ReadOnlySpan<byte> b,
        ReadOnlySpan<byte> c,
        Span<byte> result
    )
    {
        Span<ulong> al = stackalloc ulong[8];
        Span<ulong> bl = stackalloc ulong[8];
        Span<ulong> cl = stackalloc ulong[8];
        Span<ulong> product = stackalloc ulong[16];
        Span<ulong> r = stackalloc ulong[7];
        LoadScalar(a, al);
        LoadScalar(b, bl);
        LoadScalar(c, cl);

        // product = a * b + c, which is below 2^913, so its top limb is zero. The carry of c runs through every upper
        // limb, so the number of additions doesn't depend on the values.
        Multiply(al, bl, product);
        ulong carry = 0;
        for (var i = 0; i < 8; i++)
        {
            var t = (UInt128)product[i] + cl[i] + carry;
            product[i] = (ulong)t;
            carry = (ulong)(t >> 64);
        }

        for (var i = 8; i < 16; i++)
        {
            var t = (UInt128)product[i] + carry;
            product[i] = (ulong)t;
            carry = (ulong)(t >> 64);
        }

        var low = product[..15];
        ReduceWide(low, r);
        WriteScalar(r, result);
        ZeroLimbs(al);
        ZeroLimbs(bl);
        ZeroLimbs(cl);
        ZeroLimbs(product);
        ZeroLimbs(r);
    }

    /// <summary>
    /// Returns <c>true</c> when the 57-byte little-endian scalar is canonically reduced (strictly below <c>L</c>).
    /// Used to reject a non-canonical signature <c>S</c>; operates on public data, so it may branch.
    /// </summary>
    /// <param name="scalar">The 57-byte little-endian scalar, a public value.</param>
    /// <returns><c>true</c> when the scalar is below <c>L</c>; otherwise, <c>false</c>.</returns>
    public static bool IsCanonical(ReadOnlySpan<byte> scalar)
    {
        Span<ulong> r = stackalloc ulong[8];
        LoadScalar(scalar, r);
        if (r[7] != 0)
        {
            return false;
        }

        var order = OrderLimbs;
        for (var i = 6; i >= 0; i--)
        {
            if (r[i] != order[i])
            {
                return r[i] < order[i];
            }
        }

        return false; // equal to L is not canonical
    }

    // Mirrors Sc25519.ReduceWide, which reduces eight limbs with shifts of 192 and 320 bits: a fix belongs in both.
    /// <summary>
    /// Reduces a value below <c>2^959</c>, held in fifteen little-endian limbs, modulo <c>L</c> by Barrett reduction,
    /// as Algorithm 14.42 of the Handbook of Applied Cryptography gives it, with shifts of 384 and 576 bits. The
    /// quotient estimate <c>q = floor(floor(x / 2^384) * floor(2^960 / L) / 2^576)</c> is at most one below
    /// <c>floor(x / L)</c>: the quotient before its outer floor falls short of <c>x / L</c> by less than
    /// <c>(floor(x / 2^384) + floor(2^960 / L) + 1) / 2^576</c>, and that floor takes off less than 1 more, so
    /// <c>q</c> falls short of <c>x / L</c> by less than 2 whenever that sum is at most <c>2^576</c>. The value's bound
    /// is <c>2^959</c>, not the <c>2^960</c> that fifteen limbs hold, because below <c>2^959</c> the sum is below
    /// <c>2^575 + 2^515 &lt; 2^576</c>, <c>floor(2^960 / L)</c> being a 515-bit value, while from
    /// <c>2^960 - 2^898</c> up <c>floor(x / 2^384)</c> is at least <c>2^576 - 2^514</c> and the sum passes
    /// <c>2^576</c>, so the argument no longer holds. Then <c>x - q * L</c> lies below <c>2L &lt; 2^447</c>, and one
    /// conditional subtraction of <c>L</c> finishes the reduction. Every loop runs a fixed number of times, and no
    /// branch or memory index depends on the value.
    /// </summary>
    /// <param name="x">The fifteen limbs of the value, least significant first, which may be secret.</param>
    /// <param name="r">The seven limbs that receive the reduced value.</param>
    private static void ReduceWide(ReadOnlySpan<ulong> x, Span<ulong> r)
    {
        Span<ulong> estimate = stackalloc ulong[18];
        Span<ulong> multiple = stackalloc ulong[16];
        var high = x[6..];
        var barrett = BarrettLimbs;
        Multiply(high, barrett, estimate);
        var quotient = estimate[9..];
        var order = OrderLimbs;
        Multiply(quotient, order, multiple);

        // x - q * L lies below 2^448, so the low seven limbs of x and q * L give it whole: the borrow out of the
        // seventh limb is dropped, since the difference modulo 2^448 is the difference itself.
        ulong borrow = 0;
        for (var i = 0; i < 7; i++)
        {
            borrow = SubLimb(x[i], multiple[i], borrow, out var difference);
            r[i] = difference;
        }

        ConditionalSubtractL(r);
        ZeroLimbs(estimate);
        ZeroLimbs(multiple);
    }

    // Mirrors Sc25519.Multiply, the same code: a change to its carry handling belongs in both.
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
    /// <param name="r">The seven limbs of a value below <c>2L</c>, reduced in place.</param>
    [MethodImpl(Opt)]
    private static void ConditionalSubtractL(Span<ulong> r)
    {
        Span<ulong> diff = stackalloc ulong[7];
        ulong borrow = 0;
        borrow = SubLimb(r[0], L0, borrow, out diff[0]);
        borrow = SubLimb(r[1], L1, borrow, out diff[1]);
        borrow = SubLimb(r[2], L2, borrow, out diff[2]);
        borrow = SubLimb(r[3], L3, borrow, out diff[3]);
        borrow = SubLimb(r[4], L4, borrow, out diff[4]);
        borrow = SubLimb(r[5], L5, borrow, out diff[5]);
        borrow = SubLimb(r[6], L6, borrow, out diff[6]);

        // borrow == 0 means r >= L, so select the difference; otherwise keep r.
        var mask = borrow - 1; // 0xFFFF... when borrow==0, 0 when borrow==1
        for (var i = 0; i < 7; i++)
        {
            r[i] ^= mask & (r[i] ^ diff[i]);
        }

        ZeroLimbs(diff);
    }

    /// <summary>
    /// Subtracts <paramref name="b"/> and a borrow from <paramref name="a"/>, one limb of a multi-limb subtraction.
    /// </summary>
    /// <param name="a">The limb to subtract from.</param>
    /// <param name="b">The limb to subtract.</param>
    /// <param name="borrowIn">The borrow from the limb below, 0 or 1.</param>
    /// <param name="result">The difference, modulo <c>2^64</c>.</param>
    /// <returns>The borrow out, 0 or 1.</returns>
    [MethodImpl(Opt)]
    private static ulong SubLimb(ulong a, ulong b, ulong borrowIn, out ulong result)
    {
        var t = (UInt128)a - b - borrowIn;
        result = (ulong)t;
        return (ulong)(t >> 64) & 1; // borrow out
    }

    // Mirrors Sc25519.ZeroLimbs, the same code: a change to how limbs are zeroed belongs in both.
    /// <summary>
    /// Zeroes limbs that held a secret value, through a call the compiler doesn't remove.
    /// </summary>
    /// <param name="limbs">The limbs to zero.</param>
    private static void ZeroLimbs(Span<ulong> limbs)
    {
        var bytes = MemoryMarshal.AsBytes(limbs);
        CryptographicOperations.ZeroMemory(bytes);
    }

    /// <summary>
    /// Loads little-endian bytes, eight for each limb, into <paramref name="limbs"/>.
    /// </summary>
    /// <param name="bytes">The bytes, at least eight for each limb.</param>
    /// <param name="limbs">The limbs that receive the value, least significant first.</param>
    [MethodImpl(Opt)]
    private static void LoadLittleEndian(ReadOnlySpan<byte> bytes, Span<ulong> limbs)
    {
        for (var i = 0; i < limbs.Length; i++)
        {
            var limbBytes = bytes.Slice(i * 8, 8);
            limbs[i] = BinaryPrimitives.ReadUInt64LittleEndian(limbBytes);
        }
    }

    /// <summary>
    /// Loads a 57-byte little-endian scalar into eight limbs: limbs 0 to 6 full, and limb 7 the final byte.
    /// </summary>
    /// <param name="scalar">The 57-byte little-endian scalar.</param>
    /// <param name="limbs">The eight limbs that receive the scalar, least significant first.</param>
    [MethodImpl(Opt)]
    private static void LoadScalar(ReadOnlySpan<byte> scalar, Span<ulong> limbs)
    {
        LoadLittleEndian(scalar, limbs[..7]);
        limbs[7] = scalar[56];
    }

    /// <summary>
    /// Writes a reduced scalar, below <c>L &lt; 2^446</c>, as 57 little-endian bytes, whose final byte is zero.
    /// </summary>
    /// <param name="limbs">The seven limbs of the scalar, least significant first.</param>
    /// <param name="result">The 57 bytes that receive the scalar.</param>
    [MethodImpl(Opt)]
    private static void WriteScalar(ReadOnlySpan<ulong> limbs, Span<byte> result)
    {
        for (var i = 0; i < 7; i++)
        {
            var limbBytes = result.Slice(i * 8, 8);
            BinaryPrimitives.WriteUInt64LittleEndian(limbBytes, limbs[i]);
        }

        result[56] = 0;
    }
}
