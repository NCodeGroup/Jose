// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.EdDsa.Math;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.Math;

// Structural validation of the Ed25519 group: the sqrt(-1) constant, the known base-point encoding, the group order,
// and point decode round-trips. Full cryptographic validation follows from the RFC 8032 sign/verify vectors.
public class Ge25519Tests
{
    // The Ed25519 base point B compressed encoding (little-endian): y = 4/5, x even.
    private static byte[] BaseEncoding()
    {
        var bytes = new byte[32];
        bytes[0] = 0x58;
        for (var i = 1; i < 32; i++)
        {
            bytes[i] = 0x66;
        }

        return bytes;
    }

    // The group order L, little-endian.
    private static byte[] OrderL { get; } =
    [
        0xED,
        0xD3,
        0xF5,
        0x5C,
        0x1A,
        0x63,
        0x12,
        0x58,
        0xD6,
        0x9C,
        0xF7,
        0xA2,
        0xDE,
        0xF9,
        0xDE,
        0x14,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x10,
    ];

    /// <summary>Returns the point's 32-byte compressed encoding, which tells two points apart whatever their projective
    /// coordinates.</summary>
    private static byte[] Encode(in Ge25519 point)
    {
        var encoded = new byte[32];
        point.ToBytes(encoded);
        return encoded;
    }

    [Fact]
    public void SqrtMinusOne_Squared_IsMinusOne()
    {
        var sq = Fe25519.Sqr(Fe25519.SqrtMinusOne);
        var minusOne = Fe25519.Neg(Fe25519.One);
        Assert.Equal(0UL, Fe25519.Sub(sq, minusOne).IsNonZero());
    }

    [Fact]
    public void BasePoint_Encodes_ToKnownValue()
    {
        Span<byte> encoded = stackalloc byte[32];
        Ge25519.Base.ToBytes(encoded);
        Assert.Equal(BaseEncoding(), encoded.ToArray());
    }

    [Fact]
    public void ScalarMultBase_ByOrder_IsIdentity()
    {
        Span<byte> encoded = stackalloc byte[32];
        Ge25519.ScalarMultBase(OrderL).ToBytes(encoded);

        var expected = new byte[32];
        expected[0] = 0x01; // identity encodes as y = 1, x = 0

        Assert.Equal(expected, encoded.ToArray());
    }

    [Fact]
    public void BasePoint_Decode_RoundTrips()
    {
        Assert.True(Ge25519.TryFromBytes(BaseEncoding(), out var decoded));
        Span<byte> encoded = stackalloc byte[32];
        decoded.ToBytes(encoded);
        Assert.Equal(BaseEncoding(), encoded.ToArray());
    }

    [Fact]
    public void ScalarMultiples_Decode_RoundTrip()
    {
        var random = new Random(97531);
        Span<byte> scalar = stackalloc byte[32];
        Span<byte> encoded = stackalloc byte[32];
        Span<byte> reencoded = stackalloc byte[32];
        for (var i = 0; i < 50; i++)
        {
            random.NextBytes(scalar);
            scalar[31] &= 0x7F;
            Ge25519.ScalarMultBase(scalar).ToBytes(encoded);

            Assert.True(Ge25519.TryFromBytes(encoded, out var decoded));
            decoded.ToBytes(reencoded);
            Assert.True(encoded.SequenceEqual(reencoded));
        }
    }

    #region Add Tests

    [Fact]
    public void Add_CachedPoint_EqualsAddOfExtendedPoints()
    {
        var random = new Random(25519);
        var scalar = new byte[32];
        var other = new byte[32];
        for (var i = 0; i < 20; i++)
        {
            random.NextBytes(scalar);
            random.NextBytes(other);
            var p = Ge25519.ScalarMult(scalar, Ge25519.Base);
            var q = Ge25519.ScalarMult(other, Ge25519.Base);

            var expected = Encode(Ge25519.Add(p, q));
            var actual = Encode(Ge25519.Add(p, q.ToCached()));

            Assert.Equal(expected, actual);
        }
    }

    [Fact]
    public void Add_NegatedCachedPoint_IsIdentity()
    {
        byte[] scalar = [.. Enumerable.Repeat((byte)0x5A, 32)];
        var p = Ge25519.ScalarMult(scalar, Ge25519.Base);
        var expected = new byte[32];
        expected[0] = 0x01;

        var negated = Ge25519Cached.Neg(p.ToCached());
        var actual = Encode(Ge25519.Add(p, negated));

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Add_CachedIdentity_LeavesPointUnchanged()
    {
        byte[] scalar = [.. Enumerable.Repeat((byte)0xA5, 32)];
        var p = Ge25519.ScalarMult(scalar, Ge25519.Base);

        var actual = Encode(Ge25519.Add(p, Ge25519Cached.Identity));

        Assert.Equal(Encode(p), actual);
    }

    #endregion

    #region ScalarMultBase Tests

    [Fact]
    public void ScalarMultBase_RandomScalars_EqualsLadder()
    {
        var random = new Random(8032);
        var scalar = new byte[32];
        for (var i = 0; i < 100; i++)
        {
            random.NextBytes(scalar);
            scalar[31] &= 0x7F;

            var expected = Encode(Ge25519.ScalarMult(scalar, Ge25519.Base));
            var actual = Encode(Ge25519.ScalarMultBase(scalar));

            Assert.Equal(expected, actual);
        }
    }

    [Theory]
    [InlineData(0x00, 0x00)]
    [InlineData(0x01, 0x00)]
    [InlineData(0xFF, 0x7F)]
    [InlineData(0x88, 0x08)]
    [InlineData(0x77, 0x77)]
    [InlineData(0xF8, 0x40)]
    public void ScalarMultBase_EdgeScalars_EqualsLadder(byte fill, byte top)
    {
        byte[] scalar = [.. Enumerable.Repeat(fill, 32)];
        scalar[31] = top;

        var expected = Encode(Ge25519.ScalarMult(scalar, Ge25519.Base));
        var actual = Encode(Ge25519.ScalarMultBase(scalar));

        Assert.Equal(expected, actual);
    }

    #endregion

    #region DoubleScalarMultVartime Tests

    [Fact]
    public void DoubleScalarMultVartime_RandomScalars_EqualsSumOfLadders()
    {
        var random = new Random(2017);
        var a = new byte[32];
        var b = new byte[32];
        var pointScalar = new byte[32];
        for (var i = 0; i < 50; i++)
        {
            random.NextBytes(a);
            random.NextBytes(b);
            random.NextBytes(pointScalar);
            var point = Ge25519.ScalarMult(pointScalar, Ge25519.Base);
            var aPoint = Ge25519.ScalarMult(a, point);
            var bBase = Ge25519.ScalarMult(b, Ge25519.Base);

            var expected = Encode(Ge25519.Add(aPoint, bBase));
            var actual = Encode(Ge25519.DoubleScalarMultVartime(a, point, b));

            Assert.Equal(expected, actual);
        }
    }

    [Theory]
    [InlineData(0x00, 0x00)]
    [InlineData(0xFF, 0xFF)]
    [InlineData(0x00, 0xFF)]
    [InlineData(0xFF, 0x00)]
    [InlineData(0x0F, 0xF0)]
    [InlineData(0x55, 0xAA)]
    public void DoubleScalarMultVartime_EdgeScalars_EqualsSumOfLadders(byte aFill, byte bFill)
    {
        byte[] a = [.. Enumerable.Repeat(aFill, 32)];
        byte[] b = [.. Enumerable.Repeat(bFill, 32)];
        byte[] pointScalar = [.. Enumerable.Repeat((byte)0x3C, 32)];
        var point = Ge25519.ScalarMult(pointScalar, Ge25519.Base);
        var aPoint = Ge25519.ScalarMult(a, point);
        var bBase = Ge25519.ScalarMult(b, Ge25519.Base);

        var expected = Encode(Ge25519.Add(aPoint, bBase));
        var actual = Encode(Ge25519.DoubleScalarMultVartime(a, point, b));

        Assert.Equal(expected, actual);
    }

    #endregion
}
