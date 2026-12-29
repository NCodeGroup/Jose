// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Cose.Keys;
using NCode.Cose.Messages;

namespace NCode.Cose.Tests.Messages;

/// <summary>
/// Proves the decompression of a compressed elliptic curve point (RFC 9053 §7.1.1) against the uncompressed point
/// of generated keys and the ephemeral key of RFC 9052 Appendix C.3.1.
/// </summary>
public class CoseEcPointTests
{
    private const string EphemeralX =
        "98F50A4FF6C05861C8860D13A638EA56C3F5AD7590BBFBF054E1C7B4D91D6280";
    private const string EphemeralY =
        "F01400B089867804B8E9FC96C3932161F1934F4223069170D924B7E03BF822BB";
    private const string P256Prime =
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF";

    #region Decompress Tests

    [Theory]
    [InlineData(CoseEllipticCurveIdentifiers.P256)]
    [InlineData(CoseEllipticCurveIdentifiers.P384)]
    [InlineData(CoseEllipticCurveIdentifiers.P521)]
    public void Decompress_GeneratedKeys_ReturnTheUncompressedY(long curve)
    {
        var namedCurve = curve switch
        {
            CoseEllipticCurveIdentifiers.P256 => ECCurve.NamedCurves.nistP256,
            CoseEllipticCurveIdentifiers.P384 => ECCurve.NamedCurves.nistP384,
            _ => ECCurve.NamedCurves.nistP521,
        };
        for (var i = 0; i < 8; i++)
        {
            using var key = ECDiffieHellman.Create(namedCurve);
            var point = key.ExportParameters(includePrivateParameters: false).Q;
            var y = point.Y ?? throw new InvalidOperationException("The key has no y-coordinate.");
            var yIsOdd = (y[^1] & 1) == 1;

            var decompressed = CoseEcPoint.Decompress(curve, point.X, yIsOdd);

            Assert.Equal(y, decompressed);
        }
    }

    [Fact]
    public void Decompress_Rfc9052C31EphemeralKey_ReturnsThePublishedY()
    {
        var x = CoseTestKeys.Hex(EphemeralX);
        var expected = CoseTestKeys.Hex(EphemeralY);

        var y = CoseEcPoint.Decompress(CoseEllipticCurveIdentifiers.P256, x, yIsOdd: true);

        Assert.Equal(expected, y);
    }

    [Fact]
    public void Decompress_UnknownCurve_ThrowsInvalidHeader()
    {
        var exception = Assert.Throws<CoseException>(() =>
            CoseEcPoint.Decompress(4, new byte[32], yIsOdd: false)
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
        Assert.Equal(
            "The curve of a compressed point is not P-256, P-384 or P-521.",
            exception.Message
        );
    }

    [Fact]
    public void Decompress_CoordinateOfTheWrongSize_ThrowsInvalidHeader()
    {
        var exception = Assert.Throws<CoseException>(() =>
            CoseEcPoint.Decompress(CoseEllipticCurveIdentifiers.P256, new byte[31], yIsOdd: false)
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
        Assert.Equal(
            "The x-coordinate of a compressed point is not the size of its curve.",
            exception.Message
        );
    }

    [Fact]
    public void Decompress_CoordinateOffTheCurve_ThrowsInvalidHeader()
    {
        var x = new byte[32];
        x[31] = 1;

        var exception = Assert.Throws<CoseException>(() =>
            CoseEcPoint.Decompress(CoseEllipticCurveIdentifiers.P256, x, yIsOdd: false)
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
        Assert.Equal(
            "The x-coordinate of a compressed point is not on its curve.",
            exception.Message
        );
    }

    [Fact]
    public void Decompress_CoordinateThatIsNotBelowThePrime_ThrowsInvalidHeader()
    {
        var x = CoseTestKeys.Hex(P256Prime);

        var exception = Assert.Throws<CoseException>(() =>
            CoseEcPoint.Decompress(CoseEllipticCurveIdentifiers.P256, x, yIsOdd: false)
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
        Assert.Equal(
            "The x-coordinate of a compressed point is not on its curve.",
            exception.Message
        );
    }

    #endregion
}
