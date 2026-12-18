// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace NCode.Jose.EdDsa.Math;

/// <summary>
/// Element of the prime field <c>GF(2^448 - 2^224 - 1)</c> (the edwards448 "golden-ratio" prime) represented as eight
/// 56-bit limbs (radix 2^56) stored in <see cref="ulong"/>s, with <see cref="System.UInt128"/> used for products. All
/// operations are branch-free with no data-dependent memory access, so they are constant-time with respect to the field
/// value. Because <c>2^224 = 2^(56*4)</c> is limb-aligned, the reduction <c>2^448 ≡ 2^224 + 1</c> folds whole limbs.
/// Clean-room implementation of the field defined by RFC 8032 §5.2.
/// </summary>
// LimbsOf and ReadOnlyLimbsOf read the eight limbs through one reference, so the layout is part of the type's contract.
[StructLayout(LayoutKind.Sequential)]
internal struct Fe448
{
    private const ulong Mask = (1UL << 56) - 1;

    // Limbs of 2*p, each at least 2^56, so a - b never underflows: 2*p = [2M, 2M, 2M, 2M, 2M-2, 2M, 2M, 2M],
    // where M = 2^56 - 1 and the limb-4 adjustment accounts for the -2^224 term.
    private const ulong TwoM = (1UL << 57) - 2; // 2 * (2^56 - 1)
    private const ulong TwoMMinus2 = (1UL << 57) - 4; // 2 * (2^56 - 1) - 2

    private const MethodImplOptions Opt =
        MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization;

    private ulong _l0;
    private ulong _l1;
    private ulong _l2;
    private ulong _l3;
    private ulong _l4;
    private ulong _l5;
    private ulong _l6;
    private ulong _l7;

    public static Fe448 Zero => default;

    public static Fe448 One => new() { _l0 = 1 };

    [MethodImpl(Opt)]
    public static Fe448 FromUInt64(ulong value) => new() { _l0 = value };

    [MethodImpl(Opt)]
    public static Fe448 Add(in Fe448 a, in Fe448 b)
    {
        var r = new Fe448
        {
            _l0 = a._l0 + b._l0,
            _l1 = a._l1 + b._l1,
            _l2 = a._l2 + b._l2,
            _l3 = a._l3 + b._l3,
            _l4 = a._l4 + b._l4,
            _l5 = a._l5 + b._l5,
            _l6 = a._l6 + b._l6,
            _l7 = a._l7 + b._l7,
        };
        r.WeakReduce();
        return r;
    }

    [MethodImpl(Opt)]
    public static Fe448 Sub(in Fe448 a, in Fe448 b)
    {
        var r = new Fe448
        {
            _l0 = a._l0 + TwoM - b._l0,
            _l1 = a._l1 + TwoM - b._l1,
            _l2 = a._l2 + TwoM - b._l2,
            _l3 = a._l3 + TwoM - b._l3,
            _l4 = a._l4 + TwoMMinus2 - b._l4,
            _l5 = a._l5 + TwoM - b._l5,
            _l6 = a._l6 + TwoM - b._l6,
            _l7 = a._l7 + TwoM - b._l7,
        };
        r.WeakReduce();
        return r;
    }

    [MethodImpl(Opt)]
    public static Fe448 Neg(in Fe448 a) => Sub(Zero, a);

    // Zero-copy views of the eight sequential ulong limb fields as a span (C# structs default to sequential layout,
    // so the limbs are contiguous). Avoids copying limbs in and out of the field element.
    [MethodImpl(Opt)]
    private static Span<ulong> LimbsOf(ref Fe448 value)
    {
        ref var limb = ref Unsafe.As<Fe448, ulong>(ref value);
        return MemoryMarshal.CreateSpan(ref limb, 8);
    }

    [MethodImpl(Opt)]
    private static ReadOnlySpan<ulong> ReadOnlyLimbsOf(in Fe448 value)
    {
        ref var valueRef = ref Unsafe.AsRef(in value);
        ref var limb = ref Unsafe.As<Fe448, ulong>(ref valueRef);
        return MemoryMarshal.CreateReadOnlySpan(ref limb, 8);
    }

    [MethodImpl(Opt)]
    public static Fe448 Mul(in Fe448 a, in Fe448 b)
    {
        var al = ReadOnlyLimbsOf(a);
        var bl = ReadOnlyLimbsOf(b);

        // Schoolbook product into 15 limbs.
        Span<UInt128> t = stackalloc UInt128[15];
        t.Clear();
        for (var i = 0; i < 8; i++)
        {
            for (var j = 0; j < 8; j++)
            {
                t[i + j] += (UInt128)al[i] * bl[j];
            }
        }

        return Reduce(t);
    }

    [MethodImpl(Opt)]
    public static Fe448 Sqr(in Fe448 a) => Mul(a, a);

    // Folds the 15-limb product using 2^448 ≡ 2^224 + 1 (limb i -> limbs i-8 and i-4), then carry-propagates.
    [MethodImpl(Opt)]
    private static Fe448 Reduce(Span<UInt128> t)
    {
        for (var i = 14; i >= 8; i--)
        {
            t[i - 8] += t[i];
            t[i - 4] += t[i];
        }

        Fe448 result = default;
        var o = LimbsOf(ref result);
        UInt128 carry = 0;
        for (var i = 0; i < 8; i++)
        {
            t[i] += carry;
            o[i] = (ulong)t[i] & Mask;
            carry = t[i] >> 56;
        }

        // Fold the overflow beyond 2^448 back in, then a second (small) carry pass.
        var c = (ulong)carry;
        o[0] += c;
        o[4] += c;

        ulong c2 = 0;
        for (var i = 0; i < 8; i++)
        {
            var v = o[i] + c2;
            o[i] = v & Mask;
            c2 = v >> 56;
        }

        o[0] += c2;
        o[4] += c2;

        return result;
    }

    // Carry-propagates with the golden fold until every limb is below 2^56 (value correct modulo p, not canonical).
    [MethodImpl(Opt)]
    private void WeakReduce()
    {
        var o = LimbsOf(ref this);
        for (var pass = 0; pass < 2; pass++)
        {
            ulong c = 0;
            for (var i = 0; i < 8; i++)
            {
                var v = o[i] + c;
                o[i] = v & Mask;
                c = v >> 56;
            }

            o[0] += c;
            o[4] += c;
        }
    }

    /// <summary>
    /// Computes the multiplicative inverse <c>a^(p-2)</c> (and <c>0</c> for <c>0</c>) with a fixed addition chain of
    /// 447 squarings and 13 multiplications, constant-time with respect to <paramref name="a"/>.
    /// </summary>
    /// <param name="a">The field element to invert, which may be secret.</param>
    /// <returns>The inverse of <paramref name="a"/>, or 0 when it is 0.</returns>
    public static Fe448 Invert(in Fe448 a)
    {
        // p - 2 = 2^448 - 2^224 - 3 = (2^223 - 1) * 2^225 + (2^222 - 1) * 2^2 + 1.
        var e223 = Pow2To223Minus1(a, out var e222);
        var high = SqrNMul(e223, 223, e222);
        return SqrNMul(high, 2, a);
    }

    /// <summary>
    /// Computes <c>a^((p+1)/4)</c>, the principal square root candidate (p ≡ 3 mod 4), with a fixed addition chain of
    /// 445 squarings and 12 multiplications, constant-time with respect to <paramref name="a"/>.
    /// </summary>
    /// <param name="a">The field element whose square root to compute.</param>
    /// <returns>The power <c>a^((p+1)/4)</c>, a square root of <paramref name="a"/> when it has one.</returns>
    public static Fe448 Sqrt(in Fe448 a)
    {
        // (p + 1) / 4 = 2^446 - 2^222 = (2^224 - 1) * 2^222.
        var e223 = Pow2To223Minus1(a, out _);
        var e224 = SqrNMul(e223, 1, a);
        return SqrN(e224, 222);
    }

    /// <summary>
    /// Computes <c>a^(2^223 - 1)</c> with a fixed addition chain of 222 squarings and 11 multiplications, and gives
    /// <c>a^(2^222 - 1)</c>, which <see cref="Invert"/> needs, on the way. Each local <c>eN</c> holds
    /// <c>a^(2^N - 1)</c>. The schedule depends only on the exponent, so it is constant-time with respect to
    /// <paramref name="a"/>.
    /// </summary>
    /// <param name="a">The field element to raise, which may be secret.</param>
    /// <param name="e222">The power <c>a^(2^222 - 1)</c>.</param>
    /// <returns>The power <c>a^(2^223 - 1)</c>.</returns>
    private static Fe448 Pow2To223Minus1(in Fe448 a, out Fe448 e222)
    {
        var e2 = SqrNMul(a, 1, a);
        var e3 = SqrNMul(e2, 1, a);
        var e6 = SqrNMul(e3, 3, e3);
        var e12 = SqrNMul(e6, 6, e6);
        var e24 = SqrNMul(e12, 12, e12);
        var e48 = SqrNMul(e24, 24, e24);
        var e96 = SqrNMul(e48, 48, e48);
        var e192 = SqrNMul(e96, 96, e96);
        var e216 = SqrNMul(e192, 24, e24);
        e222 = SqrNMul(e216, 6, e6);
        return SqrNMul(e222, 1, a);
    }

    /// <summary>
    /// Squares <paramref name="a"/> <paramref name="count"/> times, then multiplies by <paramref name="b"/>. Kept out
    /// of line: inlining a field multiplication into <see cref="Pow2To223Minus1"/> for each link of the chain makes
    /// that method so large that the JIT compiles it into markedly slower code.
    /// </summary>
    /// <param name="a">The field element to square.</param>
    /// <param name="count">The number of squarings, at least 1, which depends on no field value.</param>
    /// <param name="b">The field element to multiply by.</param>
    /// <returns>The product <c>a^(2^count) * b</c>.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Fe448 SqrNMul(in Fe448 a, int count, in Fe448 b)
    {
        var shifted = SqrN(a, count);
        return Mul(shifted, b);
    }

    /// <summary>
    /// Squares <paramref name="a"/> <paramref name="count"/> times in a row, a count that depends on no field value.
    /// </summary>
    /// <param name="a">The field element to square.</param>
    /// <param name="count">The number of squarings, at least 1.</param>
    /// <returns>The power <c>a^(2^count)</c>.</returns>
    private static Fe448 SqrN(in Fe448 a, int count)
    {
        var result = Sqr(a);
        for (var i = 1; i < count; i++)
        {
            result = Sqr(result);
        }

        return result;
    }

    [MethodImpl(Opt)]
    public static void CMov(ref Fe448 r, in Fe448 a, ulong move)
    {
        var mask = 0UL - move;
        r._l0 ^= mask & (r._l0 ^ a._l0);
        r._l1 ^= mask & (r._l1 ^ a._l1);
        r._l2 ^= mask & (r._l2 ^ a._l2);
        r._l3 ^= mask & (r._l3 ^ a._l3);
        r._l4 ^= mask & (r._l4 ^ a._l4);
        r._l5 ^= mask & (r._l5 ^ a._l5);
        r._l6 ^= mask & (r._l6 ^ a._l6);
        r._l7 ^= mask & (r._l7 ^ a._l7);
    }

    /// <summary>
    /// Constant-time conditional swap of <paramref name="a"/> and <paramref name="b"/> when <paramref name="swap"/> is
    /// 1, leaving both unchanged when 0.
    /// </summary>
    [MethodImpl(Opt)]
    public static void CSwap(ref Fe448 a, ref Fe448 b, ulong swap)
    {
        var mask = 0UL - swap;
        var al = LimbsOf(ref a);
        var bl = LimbsOf(ref b);
        for (var i = 0; i < 8; i++)
        {
            var t = mask & (al[i] ^ bl[i]);
            al[i] ^= t;
            bl[i] ^= t;
        }
    }

    /// <summary>
    /// Loads a field element from 56 little-endian bytes (eight 7-byte limbs). Every 56-byte value is accepted,
    /// including the non-canonical ones in <c>[p, 2^448)</c>, which are processed as if reduced modulo <c>p</c>, as RFC
    /// 7748 §5 requires of X448.
    /// </summary>
    public static Fe448 FromBytes(ReadOnlySpan<byte> source)
    {
        // Limbs 0..6 overlap-read a full 64-bit word and mask to 56 bits; the final limb has only 7 bytes left.
        return new Fe448
        {
            _l0 = BinaryPrimitives.ReadUInt64LittleEndian(source) & Mask,
            _l1 = BinaryPrimitives.ReadUInt64LittleEndian(source[7..]) & Mask,
            _l2 = BinaryPrimitives.ReadUInt64LittleEndian(source[14..]) & Mask,
            _l3 = BinaryPrimitives.ReadUInt64LittleEndian(source[21..]) & Mask,
            _l4 = BinaryPrimitives.ReadUInt64LittleEndian(source[28..]) & Mask,
            _l5 = BinaryPrimitives.ReadUInt64LittleEndian(source[35..]) & Mask,
            _l6 = BinaryPrimitives.ReadUInt64LittleEndian(source[42..]) & Mask,
            _l7 = ReadLimb(source, 49),
        };
    }

    /// <summary>Writes the canonical (reduced, in <c>[0, p)</c>) 56-byte little-endian encoding (eight 7-byte
    /// limbs).</summary>
    public readonly void ToBytes(Span<byte> destination)
    {
        Span<ulong> o = stackalloc ulong[8];
        ReadOnlyLimbsOf(this).CopyTo(o);

        // Full carry to limbs < 2^56.
        for (var pass = 0; pass < 2; pass++)
        {
            ulong c = 0;
            for (var i = 0; i < 8; i++)
            {
                var v = o[i] + c;
                o[i] = v & Mask;
                c = v >> 56;
            }

            o[0] += c;
            o[4] += c;
        }

        // Conditionally subtract p (twice) to reach the canonical representative.
        SubtractPConditionally(o);
        SubtractPConditionally(o);

        destination[..56].Clear();
        WriteLimb(destination, 0, o[0]);
        WriteLimb(destination, 7, o[1]);
        WriteLimb(destination, 14, o[2]);
        WriteLimb(destination, 21, o[3]);
        WriteLimb(destination, 28, o[4]);
        WriteLimb(destination, 35, o[5]);
        WriteLimb(destination, 42, o[6]);
        WriteLimb(destination, 49, o[7]);
    }

    // p = [M, M, M, M, M-1, M, M, M]; subtract when the value is >= p, constant-time.
    [MethodImpl(Opt)]
    private static void SubtractPConditionally(Span<ulong> o)
    {
        Span<ulong> p = stackalloc ulong[8];
        p[0] = Mask;
        p[1] = Mask;
        p[2] = Mask;
        p[3] = Mask;
        p[4] = Mask - 1;
        p[5] = Mask;
        p[6] = Mask;
        p[7] = Mask;

        Span<ulong> diff = stackalloc ulong[8];
        ulong borrow = 0;
        for (var i = 0; i < 8; i++)
        {
            var t = (UInt128)o[i] - p[i] - borrow;
            diff[i] = (ulong)t & Mask;
            borrow = (ulong)(t >> 64) & 1;
        }

        // borrow == 0 means o >= p, so select the difference.
        var mask = borrow - 1;
        for (var i = 0; i < 8; i++)
        {
            o[i] ^= mask & (o[i] ^ diff[i]);
        }
    }

    /// <summary>Returns 1 when the canonical encoding is odd; otherwise 0.</summary>
    public readonly ulong IsNegative()
    {
        Span<byte> bytes = stackalloc byte[56];
        ToBytes(bytes);
        return (ulong)(bytes[0] & 1);
    }

    /// <summary>Returns 1 when the value is non-zero; otherwise 0.</summary>
    public readonly ulong IsNonZero()
    {
        Span<byte> bytes = stackalloc byte[56];
        ToBytes(bytes);
        byte acc = 0;
        foreach (var b in bytes)
        {
            acc |= b;
        }

        return acc == 0 ? 0UL : 1UL;
    }

    [MethodImpl(Opt)]
    private static ulong ReadLimb(ReadOnlySpan<byte> source, int offset)
    {
        ulong v = 0;
        for (var k = 0; k < 7; k++)
        {
            v |= (ulong)source[offset + k] << (8 * k);
        }

        return v;
    }

    [MethodImpl(Opt)]
    private static void WriteLimb(Span<byte> destination, int offset, ulong value)
    {
        for (var k = 0; k < 7; k++)
        {
            destination[offset + k] = (byte)(value >> (8 * k));
        }
    }
}
