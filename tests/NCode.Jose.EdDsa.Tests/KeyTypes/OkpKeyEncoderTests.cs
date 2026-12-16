// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Jose.EdDsa.KeyTypes;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.KeyTypes;

public class OkpKeyEncoderTests
{
    // The example Ed25519 private key of RFC 8410 section 10.3, as the DER its PEM block holds, and the seed in it.
    private const string Rfc8410Example = "302e020100300506032b657004220420" + Rfc8410Seed;

    private const string Rfc8410Seed =
        "d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842";

    // The same DER with one octet more in the privateKey OCTET STRING, after the inner one.
    private const string Rfc8410ExampleWithTrailingOctet =
        "302f020100300506032b657004230420" + Rfc8410Seed + "00";

    // The same DER with the last octet of the object identifier changed to one that no curve has.
    private const string Rfc8410ExampleOfNoCurve = "302e020100300506032b657a04220420" + Rfc8410Seed;

    // The same DER with a NULL parameter after the object identifier, which RFC 8410 section 3 leaves out.
    private const string Rfc8410ExampleWithParameters =
        "3030020100300706032b6570050004220420" + Rfc8410Seed;

    // The same DER with a seed of 31 octets, one fewer than an Ed25519 seed has.
    private const string Rfc8410ExampleWithShortSeed =
        "302d020100300506032b65700421041f"
        + "d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f447558";

    private static byte[] Hex(string value) =>
        BinaryTextEncoding.DecodeToArray(value, BinaryTextFormat.HexLower);

    #region WritePkcs8 Tests

    [Fact]
    public void WritePkcs8_GivenTheSeedOfRfc8410_ThenWritesItsDer()
    {
        var writer = BufferFactory.CreateArrayBufferWriter();

        OkpKeyEncoder.WritePkcs8(OkpCurves.Ed25519, Hex(Rfc8410Seed), ref writer);

        Assert.Equal(Hex(Rfc8410Example), writer.WrittenSpan.ToArray());
    }

    [Theory]
    [InlineData(OkpCurves.Ed25519Name)]
    [InlineData(OkpCurves.Ed448Name)]
    [InlineData(OkpCurves.X25519Name)]
    [InlineData(OkpCurves.X448Name)]
    public void WritePkcs8_GivenAKeyOfTheCurve_ThenTryReadPkcs8ReadsItBack(string curveName)
    {
        Assert.True(OkpCurves.TryGetByName(curveName, out OkpCurve? curve));
        var key = RandomNumberGenerator.GetBytes(curve.PrivateKeySize);
        var writer = BufferFactory.CreateArrayBufferWriter();

        OkpKeyEncoder.WritePkcs8(curve, key, ref writer);

        var read = OkpKeyEncoder.TryReadPkcs8(
            writer.WrittenSpan,
            out var readCurve,
            out var readKey
        );
        Assert.True(read);
        Assert.Same(curve, readCurve);
        Assert.Equal(key, readKey.ToArray());
    }

    [Fact]
    public void WritePkcs8_GivenAKeyOfAnotherSize_ThenThrows()
    {
        var writer = BufferFactory.CreateArrayBufferWriter();

        var exception = Assert.Throws<ArgumentException>(() =>
            OkpKeyEncoder.WritePkcs8(OkpCurves.Ed25519, new byte[31], ref writer)
        );

        Assert.Equal("privateKey", exception.ParamName);
        Assert.Equal(0, writer.WrittenCount);
    }

    #endregion

    #region TryReadPkcs8 Tests

    [Fact]
    public void TryReadPkcs8_GivenTheDerOfRfc8410_ThenReadsTheSeedInPlace()
    {
        var pkcs8 = Hex(Rfc8410Example);

        var read = OkpKeyEncoder.TryReadPkcs8(pkcs8, out var curve, out var seed);

        var isInPlace = seed.Overlaps(pkcs8);
        Assert.True(read);
        Assert.Same(OkpCurves.Ed25519, curve);
        Assert.True(isInPlace);
        Assert.Equal(Hex(Rfc8410Seed), seed.ToArray());
    }

    [Fact]
    public void TryReadPkcs8_GivenAnOctetAfterTheInnerOctetString_ThenReturnsFalse()
    {
        var pkcs8 = Hex(Rfc8410ExampleWithTrailingOctet);

        var read = OkpKeyEncoder.TryReadPkcs8(pkcs8, out var curve, out _);

        Assert.False(read);
        Assert.Null(curve);
    }

    [Fact]
    public void TryReadPkcs8_GivenAnObjectIdentifierThatNoCurveHas_ThenReturnsFalse()
    {
        var pkcs8 = Hex(Rfc8410ExampleOfNoCurve);

        var read = OkpKeyEncoder.TryReadPkcs8(pkcs8, out var curve, out _);

        Assert.False(read);
        Assert.Null(curve);
    }

    [Fact]
    public void TryReadPkcs8_GivenAParameterAfterTheObjectIdentifier_ThenReturnsFalse()
    {
        var pkcs8 = Hex(Rfc8410ExampleWithParameters);

        var read = OkpKeyEncoder.TryReadPkcs8(pkcs8, out var curve, out _);

        Assert.False(read);
        Assert.Null(curve);
    }

    [Fact]
    public void TryReadPkcs8_GivenASeedOfAnotherSize_ThenReturnsFalse()
    {
        var pkcs8 = Hex(Rfc8410ExampleWithShortSeed);

        var read = OkpKeyEncoder.TryReadPkcs8(pkcs8, out var curve, out _);

        Assert.False(read);
        Assert.Null(curve);
    }

    [Fact]
    public void TryReadPkcs8_GivenADerThatEndsBeforeItsLength_ThenReturnsFalse()
    {
        var pkcs8 = Hex(Rfc8410Example)[..20];

        var read = OkpKeyEncoder.TryReadPkcs8(pkcs8, out var curve, out _);

        Assert.False(read);
        Assert.Null(curve);
    }

    #endregion
}
