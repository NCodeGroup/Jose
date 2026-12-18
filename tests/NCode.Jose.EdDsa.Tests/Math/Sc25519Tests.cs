// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Numerics;
using NCode.Jose.EdDsa.Math;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.Math;

// Validates the constant-time scalar arithmetic modulo L against a BigInteger reference, independent of the limb
// arithmetic, over randomized inputs and the edge values of the reduction.
public class Sc25519Tests
{
    private static BigInteger L { get; } =
        BigInteger.Pow(2, 252)
        + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);

    /// <summary>The largest multiple of <c>L</c> that fits in 64 bytes.</summary>
    private static BigInteger TopMultipleOfL { get; } = (BigInteger.Pow(2, 512) - 1) / L * L;

    /// <summary>The 64-byte values whose reduction a wrong quotient estimate or a missed conditional subtraction would
    /// get wrong: 0 and 1, the values around <c>L</c>, <c>2L</c>, <c>3L</c> and <c>L^2</c>, the powers of two at the
    /// limbs' edges, and the largest values.</summary>
    private static BigInteger[] WideEdgeValues { get; } =
    [
        BigInteger.Zero,
        BigInteger.One,
        L - 1,
        L,
        L + 1,
        (2 * L) - 1,
        2 * L,
        (2 * L) + 1,
        (3 * L) - 1,
        3 * L,
        (L * L) - 1,
        L * L,
        BigInteger.Pow(2, 252) - 1,
        BigInteger.Pow(2, 252),
        BigInteger.Pow(2, 253),
        BigInteger.Pow(2, 255),
        BigInteger.Pow(2, 256) - 1,
        BigInteger.Pow(2, 256),
        BigInteger.Pow(2, 320) - 1,
        BigInteger.Pow(2, 320),
        BigInteger.Pow(2, 448),
        BigInteger.Pow(2, 511),
        TopMultipleOfL - 1,
        TopMultipleOfL,
        BigInteger.Pow(2, 512) - 1,
    ];

    /// <summary>The 32-byte scalars at the edges of <see cref="Sc25519.MulAdd"/>'s inputs: 0, 1 and 2, the values
    /// around <c>L</c>, the clamped scalars' extremes and the largest value.</summary>
    private static BigInteger[] ScalarEdgeValues { get; } =
    [
        BigInteger.Zero,
        BigInteger.One,
        new BigInteger(2),
        L - 1,
        L,
        L + 1,
        BigInteger.Pow(2, 252),
        BigInteger.Pow(2, 255) - 1,
        BigInteger.Pow(2, 256) - 1,
    ];

    private static BigInteger FromLe(ReadOnlySpan<byte> bytes) =>
        new(bytes, isUnsigned: true, isBigEndian: false);

    #region Reduce Tests

    [Fact]
    public void Reduce_RandomWideValues_MatchesBigInteger()
    {
        var random = new Random(111);
        Span<byte> wide = stackalloc byte[64];
        Span<byte> result = stackalloc byte[32];
        for (var i = 0; i < 2000; i++)
        {
            random.NextBytes(wide);
            Sc25519.Reduce(wide, result);
            Assert.Equal(FromLe(wide) % L, FromLe(result));
        }
    }

    [Fact]
    public void Reduce_ValueBelowL_IsUnchanged()
    {
        var random = new Random(222);
        Span<byte> wide = stackalloc byte[64];
        Span<byte> result = stackalloc byte[32];
        Span<byte> raw = stackalloc byte[31];
        for (var i = 0; i < 500; i++)
        {
            random.NextBytes(raw);
            var scalar = FromLe(raw) % L; // < 2^248 < L
            wide.Clear();
            WriteLe(scalar, wide);
            Sc25519.Reduce(wide, result);
            Assert.Equal(scalar, FromLe(result));
        }
    }

    [Fact]
    public void Reduce_EdgeValues_MatchesBigInteger()
    {
        Span<byte> wide = stackalloc byte[64];
        Span<byte> result = stackalloc byte[32];
        foreach (var value in WideEdgeValues)
        {
            WriteLe(value, wide);
            Sc25519.Reduce(wide, result);
            Assert.Equal(value % L, FromLe(result));
        }
    }

    [Fact]
    public void Reduce_RandomMultiplesOfLWithEdgeRemainders_MatchesBigInteger()
    {
        var random = new Random(444);
        var quotientBound = BigInteger.Pow(2, 512) / L;
        Span<byte> raw = stackalloc byte[33];
        Span<byte> wide = stackalloc byte[64];
        Span<byte> result = stackalloc byte[32];
        BigInteger[] remainders = [BigInteger.Zero, BigInteger.One, L - 1];
        for (var i = 0; i < 500; i++)
        {
            random.NextBytes(raw);
            var quotient = FromLe(raw) % quotientBound;
            foreach (var remainder in remainders)
            {
                WriteLe((quotient * L) + remainder, wide);
                Sc25519.Reduce(wide, result);
                Assert.Equal(remainder, FromLe(result));
            }
        }
    }

    #endregion

    #region MulAdd Tests

    [Fact]
    public void MulAdd_RandomScalars_MatchesBigInteger()
    {
        var random = new Random(333);
        Span<byte> a = stackalloc byte[32];
        Span<byte> b = stackalloc byte[32];
        Span<byte> c = stackalloc byte[32];
        Span<byte> result = stackalloc byte[32];
        for (var i = 0; i < 2000; i++)
        {
            random.NextBytes(a);
            random.NextBytes(b);
            random.NextBytes(c);
            Sc25519.MulAdd(a, b, c, result);
            var expected = (FromLe(a) * FromLe(b) + FromLe(c)) % L;
            Assert.Equal(expected, FromLe(result));
        }
    }

    [Fact]
    public void MulAdd_EdgeScalars_MatchesBigInteger()
    {
        Span<byte> a = stackalloc byte[32];
        Span<byte> b = stackalloc byte[32];
        Span<byte> c = stackalloc byte[32];
        Span<byte> result = stackalloc byte[32];
        foreach (var aValue in ScalarEdgeValues)
        {
            WriteLe(aValue, a);
            foreach (var bValue in ScalarEdgeValues)
            {
                WriteLe(bValue, b);
                foreach (var cValue in ScalarEdgeValues)
                {
                    WriteLe(cValue, c);
                    Sc25519.MulAdd(a, b, c, result);
                    var expected = (aValue * bValue + cValue) % L;
                    Assert.Equal(expected, FromLe(result));
                }
            }
        }
    }

    #endregion

    private static void WriteLe(BigInteger value, Span<byte> destination)
    {
        destination.Clear();
        var src = value.ToByteArray(isUnsigned: true, isBigEndian: false);
        src.AsSpan(0, System.Math.Min(src.Length, destination.Length)).CopyTo(destination);
    }
}
