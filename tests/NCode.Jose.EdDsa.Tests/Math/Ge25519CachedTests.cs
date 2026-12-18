// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.EdDsa.Math;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.Math;

/// <summary>
/// Tests of <see cref="Ge25519Cached"/>: its identity, its branch-free negation and its constant-time conditional move,
/// each checked coordinate by coordinate. The tests of <see cref="Ge25519.Add(in Ge25519, in Ge25519Cached)"/>, which
/// adds a cached point, are in <see cref="Ge25519Tests"/>.
/// </summary>
public class Ge25519CachedTests
{
    /// <summary>
    /// Returns the canonical encodings of a cached point's four coordinates, which tell two cached points apart whatever
    /// the limbs that represent each coordinate.
    /// </summary>
    /// <param name="point">The cached point to encode.</param>
    /// <returns>The 32-byte encodings of <c>Y + X</c>, <c>Y - X</c>, <c>Z</c> and <c>2*d*T</c>, in that order.</returns>
    private static byte[] Coordinates(in Ge25519Cached point)
    {
        var bytes = new byte[128];
        point.YPlusX.ToBytes(bytes.AsSpan(0, 32));
        point.YMinusX.ToBytes(bytes.AsSpan(32, 32));
        point.Z.ToBytes(bytes.AsSpan(64, 32));
        point.T2d.ToBytes(bytes.AsSpan(96, 32));
        return bytes;
    }

    /// <summary>
    /// Returns a multiple of the base point through the reference ladder.
    /// </summary>
    /// <param name="fill">The byte that fills each of the scalar's 32 bytes.</param>
    /// <returns>The base point multiplied by the scalar.</returns>
    private static Ge25519 Multiple(byte fill)
    {
        byte[] scalar = [.. Enumerable.Repeat(fill, 32)];
        return Ge25519.ScalarMult(scalar, Ge25519.Base);
    }

    #region Identity Property Tests

    [Fact]
    public void Identity_Get_IsCachedFormOfNeutralPoint()
    {
        var expected = new byte[128];
        expected[0] = 0x01;
        expected[32] = 0x01;
        expected[64] = 0x01;

        var actual = Coordinates(Ge25519Cached.Identity);

        Assert.Equal(expected, actual);
    }

    #endregion

    #region Neg Tests

    [Fact]
    public void Neg_CachedPoint_EqualsCachedFormOfNegatedPoint()
    {
        var point = Multiple(0x5A);
        var expected = Coordinates(Ge25519.Neg(point).ToCached());

        var actual = Coordinates(Ge25519Cached.Neg(point.ToCached()));

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Neg_Identity_IsIdentity()
    {
        var expected = Coordinates(Ge25519Cached.Identity);

        var actual = Coordinates(Ge25519Cached.Neg(Ge25519Cached.Identity));

        Assert.Equal(expected, actual);
    }

    #endregion

    #region CMov Tests

    [Fact]
    public void CMov_MoveOne_CopiesPoint()
    {
        var target = Multiple(0x5A).ToCached();
        var source = Multiple(0xA5).ToCached();
        var expected = Coordinates(source);
        Assert.NotEqual(expected, Coordinates(target));

        Ge25519Cached.CMov(ref target, source, 1);

        Assert.Equal(expected, Coordinates(target));
    }

    [Fact]
    public void CMov_MoveZero_KeepsPoint()
    {
        var target = Multiple(0x5A).ToCached();
        var source = Multiple(0xA5).ToCached();
        var expected = Coordinates(target);
        Assert.NotEqual(expected, Coordinates(source));

        Ge25519Cached.CMov(ref target, source, 0);

        Assert.Equal(expected, Coordinates(target));
    }

    #endregion
}
