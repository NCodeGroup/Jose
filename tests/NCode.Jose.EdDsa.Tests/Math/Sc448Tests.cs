// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Numerics;
using NCode.Jose.EdDsa.Math;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.Math;

// Validates the constant-time Ed448 scalar arithmetic modulo L against a BigInteger reference, independent of the limb
// arithmetic, over randomized inputs and the edge values of the reduction.
public class Sc448Tests
{
    private static BigInteger L { get; } =
        BigInteger.Pow(2, 446)
        - BigInteger.Parse(
            "13818066809895115352007386748515426880336692474882178609894547503885",
            CultureInfo.InvariantCulture
        );

    /// <summary>
    /// Gets the largest multiple of <c>L</c> that fits in 114 bytes.
    /// </summary>
    private static BigInteger TopMultipleOfL { get; } = (BigInteger.Pow(2, 912) - 1) / L * L;

    /// <summary>
    /// Gets the 114-byte values whose reduction a wrong quotient estimate or a missed conditional subtraction would get
    /// wrong: 0 and 1, the values around <c>L</c>, <c>2L</c>, <c>3L</c> and <c>L^2</c>, the powers of two at the
    /// limbs' and the shifts' edges, and the largest values.
    /// </summary>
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
        BigInteger.Pow(2, 384) - 1,
        BigInteger.Pow(2, 384),
        BigInteger.Pow(2, 446) - 1,
        BigInteger.Pow(2, 446),
        BigInteger.Pow(2, 447),
        BigInteger.Pow(2, 448) - 1,
        BigInteger.Pow(2, 448),
        BigInteger.Pow(2, 576) - 1,
        BigInteger.Pow(2, 576),
        BigInteger.Pow(2, 896),
        BigInteger.Pow(2, 911),
        TopMultipleOfL - 1,
        TopMultipleOfL,
        BigInteger.Pow(2, 912) - 1,
    ];

    /// <summary>
    /// Gets the 57-byte scalars at the edges of <see cref="Sc448.MulAdd"/>'s inputs: 0, 1 and 2, the values around
    /// <c>L</c>, the clamped scalars' extremes and the largest value.
    /// </summary>
    private static BigInteger[] ScalarEdgeValues { get; } =
    [
        BigInteger.Zero,
        BigInteger.One,
        new BigInteger(2),
        L - 1,
        L,
        L + 1,
        BigInteger.Pow(2, 447),
        BigInteger.Pow(2, 448) - 4,
        BigInteger.Pow(2, 456) - 1,
    ];

    private static BigInteger FromLe(ReadOnlySpan<byte> bytes) =>
        new(bytes, isUnsigned: true, isBigEndian: false);

    #region Reduce Tests

    [Fact]
    public void Reduce_RandomWideValues_MatchesBigInteger()
    {
        var random = new Random(4480);
        Span<byte> wide = stackalloc byte[114];
        Span<byte> result = stackalloc byte[57];
        for (var i = 0; i < 1000; i++)
        {
            random.NextBytes(wide);
            Sc448.Reduce(wide, result);
            Assert.Equal(FromLe(wide) % L, FromLe(result));
        }
    }

    [Fact]
    public void Reduce_EdgeValues_MatchesBigInteger()
    {
        Span<byte> wide = stackalloc byte[114];
        Span<byte> result = stackalloc byte[57];
        foreach (var value in WideEdgeValues)
        {
            WriteLe(value, wide);
            Sc448.Reduce(wide, result);
            Assert.Equal(value % L, FromLe(result));
        }
    }

    [Fact]
    public void Reduce_RandomMultiplesOfLWithEdgeRemainders_MatchesBigInteger()
    {
        var random = new Random(4482);
        var quotientBound = BigInteger.Pow(2, 912) / L;
        Span<byte> raw = stackalloc byte[59];
        Span<byte> wide = stackalloc byte[114];
        Span<byte> result = stackalloc byte[57];
        BigInteger[] remainders = [BigInteger.Zero, BigInteger.One, L - 1];
        for (var i = 0; i < 500; i++)
        {
            random.NextBytes(raw);
            var quotient = FromLe(raw) % quotientBound;
            foreach (var remainder in remainders)
            {
                WriteLe((quotient * L) + remainder, wide);
                Sc448.Reduce(wide, result);
                Assert.Equal(remainder, FromLe(result));
            }
        }
    }

    #endregion

    #region MulAdd Tests

    [Fact]
    public void MulAdd_RandomScalars_MatchesBigInteger()
    {
        var random = new Random(4481);
        Span<byte> a = stackalloc byte[57];
        Span<byte> b = stackalloc byte[57];
        Span<byte> c = stackalloc byte[57];
        Span<byte> result = stackalloc byte[57];
        for (var i = 0; i < 1000; i++)
        {
            random.NextBytes(a);
            random.NextBytes(b);
            random.NextBytes(c);
            Sc448.MulAdd(a, b, c, result);
            var expected = (FromLe(a) * FromLe(b) + FromLe(c)) % L;
            Assert.Equal(expected, FromLe(result));
        }
    }

    [Fact]
    public void MulAdd_EdgeScalars_MatchesBigInteger()
    {
        Span<byte> a = stackalloc byte[57];
        Span<byte> b = stackalloc byte[57];
        Span<byte> c = stackalloc byte[57];
        Span<byte> result = stackalloc byte[57];
        foreach (var aValue in ScalarEdgeValues)
        {
            WriteLe(aValue, a);
            foreach (var bValue in ScalarEdgeValues)
            {
                WriteLe(bValue, b);
                foreach (var cValue in ScalarEdgeValues)
                {
                    WriteLe(cValue, c);
                    Sc448.MulAdd(a, b, c, result);
                    var expected = (aValue * bValue + cValue) % L;
                    Assert.Equal(expected, FromLe(result));
                }
            }
        }
    }

    #endregion

    #region IsCanonical Tests

    [Fact]
    public void IsCanonical_DistinguishesBelowAndAtOrAboveL()
    {
        Span<byte> below = stackalloc byte[57];
        WriteLe(L - 1, below);
        Assert.True(Sc448.IsCanonical(below));

        Span<byte> atL = stackalloc byte[57];
        WriteLe(L, atL);
        Assert.False(Sc448.IsCanonical(atL));
    }

    [Fact]
    public void IsCanonical_LastByteSet_IsFalse()
    {
        Span<byte> scalar = stackalloc byte[57];
        scalar[56] = 0x01;

        var actual = Sc448.IsCanonical(scalar);

        Assert.False(actual);
    }

    #endregion

    private static void WriteLe(BigInteger value, Span<byte> destination)
    {
        destination.Clear();
        var src = value.ToByteArray(isUnsigned: true, isBigEndian: false);
        src.AsSpan(0, System.Math.Min(src.Length, destination.Length)).CopyTo(destination);
    }
}
