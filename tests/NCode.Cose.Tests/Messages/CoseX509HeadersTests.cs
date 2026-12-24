// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using System.Security.Cryptography;
using NCode.Cose.Messages;

namespace NCode.Cose.Tests.Messages;

public class CoseX509HeadersTests
{
    private byte[] Certificate { get; } = [0x30, 0x03, 0x02, 0x01, 0x05];

    private static CoseValue Value(string hex) => CoseValue.FromEncodedValue(CoseTestKeys.Hex(hex));

    private static CoseValue Thumbprint(long algorithm, byte[] hash)
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(2);
        writer.WriteInt64(algorithm);
        writer.WriteByteString(hash);
        writer.WriteEndArray();
        return CoseValue.FromEncodedValue(writer.Encode());
    }

    #region IsChain Tests

    [Theory]
    [InlineData("4101")]
    [InlineData("8241014102")]
    public void IsChain_WhenTheValueIsAByteStringOrAnArrayOfTwo_ReturnsTrue(string hex)
    {
        Assert.True(CoseX509Headers.IsChain(Value(hex)));
    }

    [Theory]
    [InlineData("01")]
    [InlineData("80")]
    [InlineData("814101")]
    [InlineData("82410101")]
    public void IsChain_WhenTheValueIsAnotherShape_ReturnsFalse(string hex)
    {
        Assert.False(CoseX509Headers.IsChain(Value(hex)));
    }

    #endregion

    #region IsThumbprint Tests

    [Theory]
    [InlineData("82204101")]
    [InlineData("8261614101")]
    public void IsThumbprint_WhenTheValueIsAnAlgorithmAndAHash_ReturnsTrue(string hex)
    {
        Assert.True(CoseX509Headers.IsThumbprint(Value(hex)));
    }

    [Theory]
    [InlineData("4101")]
    [InlineData("8120")]
    [InlineData("8241014101")]
    [InlineData("822001")]
    [InlineData("8320410101")]
    public void IsThumbprint_WhenTheValueIsAnotherShape_ReturnsFalse(string hex)
    {
        Assert.False(CoseX509Headers.IsThumbprint(Value(hex)));
    }

    #endregion

    #region ReadChain Tests

    [Fact]
    public void ReadChain_WhenTheValueIsAByteString_ReturnsOneCertificate()
    {
        var certificates = CoseX509Headers.ReadChain(Value("4101"));

        var certificate = Assert.Single(certificates);
        Assert.Equal(new byte[] { 0x01 }, certificate.ToArray());
    }

    [Fact]
    public void ReadChain_WhenTheValueIsAnArray_ReturnsTheCertificatesInOrder()
    {
        var certificates = CoseX509Headers.ReadChain(Value("8241014102"));

        Assert.Equal(2, certificates.Count);
        Assert.Equal(new byte[] { 0x01 }, certificates[0].ToArray());
        Assert.Equal(new byte[] { 0x02 }, certificates[1].ToArray());
    }

    #endregion

    #region CreateChain Tests

    [Fact]
    public void CreateChain_WhenGivenOneCertificate_WritesAByteString()
    {
        ReadOnlyMemory<byte>[] certificates = [new byte[] { 0x01 }];

        var value = CoseX509Headers.CreateChain(certificates);

        Assert.Equal(CoseTestKeys.Hex("4101"), value.EncodedValue.ToArray());
    }

    [Fact]
    public void CreateChain_WhenGivenTwoCertificates_WritesAnArray()
    {
        ReadOnlyMemory<byte>[] certificates = [new byte[] { 0x01 }, new byte[] { 0x02 }];

        var value = CoseX509Headers.CreateChain(certificates);

        Assert.Equal(CoseTestKeys.Hex("8241014102"), value.EncodedValue.ToArray());
    }

    #endregion

    #region CreateThumbprint Tests

    [Fact]
    public void CreateThumbprint_WhenGivenACertificate_WritesItsSha256Hash()
    {
        var value = CoseX509Headers.CreateThumbprintFromHash(SHA256.HashData(Certificate));

        var expected = Thumbprint(CoseX509Headers.Sha256, SHA256.HashData(Certificate));
        Assert.Equal(expected.EncodedValue.ToArray(), value.EncodedValue.ToArray());
    }

    #endregion

    #region MatchesThumbprint Tests

    [Theory]
    [InlineData(-16L)]
    [InlineData(-43L)]
    [InlineData(-44L)]
    public void MatchesThumbprint_WhenTheHashIsTheCertificates_ReturnsTrue(long algorithm)
    {
        var hash = algorithm switch
        {
            CoseX509Headers.Sha256 => SHA256.HashData(Certificate),
            CoseX509Headers.Sha384 => SHA384.HashData(Certificate),
            _ => SHA512.HashData(Certificate),
        };

        var thumbprint = Thumbprint(algorithm, hash);

        Assert.True(CoseX509Headers.MatchesThumbprint(thumbprint, Certificate));
    }

    [Fact]
    public void MatchesThumbprint_WhenTheHashIsOfAnotherCertificate_ReturnsFalse()
    {
        byte[] other = [0x30, 0x03, 0x02, 0x01, 0x06];
        var thumbprint = Thumbprint(CoseX509Headers.Sha256, SHA256.HashData(other));

        Assert.False(CoseX509Headers.MatchesThumbprint(thumbprint, Certificate));
    }

    [Fact]
    public void MatchesThumbprint_WhenTheAlgorithmIsAnotherHash_ReturnsFalse()
    {
        var thumbprint = Thumbprint(-14, SHA256.HashData(Certificate));

        Assert.False(CoseX509Headers.MatchesThumbprint(thumbprint, Certificate));
    }

    [Fact]
    public void MatchesThumbprint_WhenTheAlgorithmIsText_ReturnsFalse()
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(2);
        writer.WriteTextString("SHA-256");
        writer.WriteByteString(SHA256.HashData(Certificate));
        writer.WriteEndArray();
        var thumbprint = CoseValue.FromEncodedValue(writer.Encode());

        Assert.False(CoseX509Headers.MatchesThumbprint(thumbprint, Certificate));
    }

    #endregion
}
