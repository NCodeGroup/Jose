// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.EdDsa.Math;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.Math;

// Structural validation of the edwards448 group: the base point, the group order, and point decode round-trips.
public class Ge448Tests
{
    // The group order L, 57-byte little-endian.
    private static byte[] OrderL { get; } =
    [
        0xF3,
        0x44,
        0x58,
        0xAB,
        0x92,
        0xC2,
        0x78,
        0x23,
        0x55,
        0x8F,
        0xC5,
        0x8D,
        0x72,
        0xC2,
        0x6C,
        0x21,
        0x90,
        0x36,
        0xD6,
        0xAE,
        0x49,
        0xDB,
        0x4E,
        0xC4,
        0xE9,
        0x23,
        0xCA,
        0x7C,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0x3F,
        0x00,
    ];

    /// <summary>
    /// Returns the point's 57-byte compressed encoding, which tells two points apart whatever their projective
    /// coordinates.
    /// </summary>
    /// <param name="point">The point to encode.</param>
    /// <returns>The point's encoding.</returns>
    private static byte[] Encode(in Ge448 point)
    {
        var encoded = new byte[57];
        point.ToBytes(encoded);
        return encoded;
    }

    private static byte[] IdentityEncoding()
    {
        var bytes = new byte[57];
        bytes[0] = 0x01; // y = 1, x = 0
        return bytes;
    }

    [Fact]
    public void ScalarMultBase_ByOrder_IsIdentity()
    {
        Span<byte> encoded = stackalloc byte[57];
        Ge448.ScalarMultBase(OrderL).ToBytes(encoded);
        Assert.Equal(IdentityEncoding(), encoded.ToArray());
    }

    [Fact]
    public void BasePoint_Decode_RoundTrips()
    {
        Span<byte> encoded = stackalloc byte[57];
        Ge448.Base.ToBytes(encoded);
        Assert.True(Ge448.TryFromBytes(encoded, out var decoded));

        Span<byte> reencoded = stackalloc byte[57];
        decoded.ToBytes(reencoded);
        Assert.True(encoded.SequenceEqual(reencoded));
    }

    [Fact]
    public void ScalarMultiples_Decode_RoundTrip()
    {
        var random = new Random(448555);
        Span<byte> scalar = stackalloc byte[57];
        Span<byte> encoded = stackalloc byte[57];
        Span<byte> reencoded = stackalloc byte[57];
        for (var i = 0; i < 25; i++)
        {
            random.NextBytes(scalar);
            scalar[56] = 0;
            Ge448.ScalarMultBase(scalar).ToBytes(encoded);

            Assert.True(Ge448.TryFromBytes(encoded, out var decoded));
            decoded.ToBytes(reencoded);
            Assert.True(encoded.SequenceEqual(reencoded));
        }
    }

    #region ScalarMultBase Tests

    [Fact]
    public void ScalarMultBase_RandomScalars_EqualsLadder()
    {
        var random = new Random(8032448);
        var scalar = new byte[57];
        for (var i = 0; i < 50; i++)
        {
            random.NextBytes(scalar);
            scalar[56] = 0;

            var expected = Encode(Ge448.ScalarMult(scalar, Ge448.Base));
            var actual = Encode(Ge448.ScalarMultBase(scalar));

            Assert.Equal(expected, actual);
        }
    }

    [Theory]
    [InlineData(0x00, 0x00)]
    [InlineData(0x01, 0x00)]
    [InlineData(0xFF, 0xFF)]
    [InlineData(0x88, 0x88)]
    [InlineData(0x77, 0x77)]
    [InlineData(0xFC, 0x80)]
    [InlineData(0x00, 0x80)]
    public void ScalarMultBase_EdgeScalars_EqualsLadder(byte fill, byte top)
    {
        byte[] scalar = [.. Enumerable.Repeat(fill, 57)];
        scalar[55] = top;
        scalar[56] = 0;

        var expected = Encode(Ge448.ScalarMult(scalar, Ge448.Base));
        var actual = Encode(Ge448.ScalarMultBase(scalar));

        Assert.Equal(expected, actual);
    }

    #endregion

    #region DoubleScalarMultVartime Tests

    [Fact]
    public void DoubleScalarMultVartime_RandomScalars_EqualsSumOfLadders()
    {
        var random = new Random(8032449);
        var a = new byte[57];
        var b = new byte[57];
        var pointScalar = new byte[57];
        for (var i = 0; i < 20; i++)
        {
            random.NextBytes(a);
            random.NextBytes(b);
            random.NextBytes(pointScalar);
            var point = Ge448.ScalarMult(pointScalar, Ge448.Base);
            var aPoint = Ge448.ScalarMult(a, point);
            var bBase = Ge448.ScalarMult(b, Ge448.Base);

            var expected = Encode(Ge448.Add(aPoint, bBase));
            var actual = Encode(Ge448.DoubleScalarMultVartime(a, point, b));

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
        byte[] a = [.. Enumerable.Repeat(aFill, 57)];
        byte[] b = [.. Enumerable.Repeat(bFill, 57)];
        byte[] pointScalar = [.. Enumerable.Repeat((byte)0x3C, 57)];
        var point = Ge448.ScalarMult(pointScalar, Ge448.Base);
        var aPoint = Ge448.ScalarMult(a, point);
        var bBase = Ge448.ScalarMult(b, Ge448.Base);

        var expected = Encode(Ge448.Add(aPoint, bBase));
        var actual = Encode(Ge448.DoubleScalarMultVartime(a, point, b));

        Assert.Equal(expected, actual);
    }

    #endregion
}
