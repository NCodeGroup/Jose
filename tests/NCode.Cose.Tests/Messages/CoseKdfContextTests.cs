// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Cose.Messages;

namespace NCode.Cose.Tests.Messages;

/// <summary>
/// Proves the <c>COSE_KDF_Context</c> (RFC 9053 §5.2) against the cose-wg Examples, and the decompression of a
/// compressed elliptic curve point (RFC 9053 §7.1.1) against the uncompressed point of generated keys.
/// </summary>
public class CoseKdfContextTests
{
    private static Dictionary<CoseLabel, CoseValue> Empty() => [];

    #region Encode Tests

    [Fact]
    public void Encode_NoPartyValues_ProducesTheExampleContext()
    {
        var protectedBytes = CoseTestKeys.Hex("A1013818");

        var context = CoseKdfContext.Encode(1, 128, protectedBytes, Empty(), Empty());

        Assert.Equal(CoseTestKeys.Hex("840183F6F6F683F6F6F682188044A1013818"), context);
    }

    [Fact]
    public void Encode_PartyValues_WritesThemInTheirPositions()
    {
        var unprotected = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseHeaderLabels.PartyUIdentity] = CoseValue.FromByteString([0xAA]),
            [CoseHeaderLabels.PartyUNonce] = CoseValue.FromInt64(1),
            [CoseHeaderLabels.PartyVOther] = CoseValue.FromByteString([0xBB]),
        };

        var context = CoseKdfContext.Encode(1, 128, [0xA0], Empty(), unprotected);

        Assert.Equal(CoseTestKeys.Hex("84018341AA01F683F6F641BB82188041A0"), context);
    }

    [Fact]
    public void Encode_PartyIdentityThatIsNotAByteString_ThrowsInvalidHeader()
    {
        var unprotected = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseHeaderLabels.PartyVIdentity] = CoseValue.FromInt64(1),
        };

        var exception = Assert.Throws<CoseException>(() =>
            CoseKdfContext.Encode(1, 128, [0xA0], Empty(), unprotected)
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
    }

    [Fact]
    public void ReadSalt_SaltThatIsNotAByteString_ThrowsInvalidHeader()
    {
        var unprotected = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseHeaderLabels.Salt] = CoseValue.FromInt64(1),
        };

        var exception = Assert.Throws<CoseException>(() =>
            CoseKdfContext.ReadSalt(Empty(), unprotected)
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
    }

    #endregion

    #region Decompress Tests

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Decompress_GeneratedKeys_ReturnTheUncompressedY(long curve)
    {
        var namedCurve = curve switch
        {
            1 => ECCurve.NamedCurves.nistP256,
            2 => ECCurve.NamedCurves.nistP384,
            _ => ECCurve.NamedCurves.nistP521,
        };
        for (var i = 0; i < 8; i++)
        {
            using var key = ECDiffieHellman.Create(namedCurve);
            var point = key.ExportParameters(includePrivateParameters: false).Q;
            var y = point.Y!;
            var yIsOdd = (y[^1] & 1) == 1;

            var decompressed = CoseEcPoint.Decompress(curve, point.X, yIsOdd);

            Assert.Equal(y, decompressed);
        }
    }

    [Fact]
    public void Decompress_UnknownCurve_ThrowsInvalidHeader()
    {
        var exception = Assert.Throws<CoseException>(() =>
            CoseEcPoint.Decompress(4, new byte[32], yIsOdd: false)
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
    }

    [Fact]
    public void Decompress_CoordinateOfTheWrongSize_ThrowsInvalidHeader()
    {
        var exception = Assert.Throws<CoseException>(() =>
            CoseEcPoint.Decompress(1, new byte[31], yIsOdd: false)
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
    }

    #endregion
}
