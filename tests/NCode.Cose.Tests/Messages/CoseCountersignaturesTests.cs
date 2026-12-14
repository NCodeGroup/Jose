// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Messages;
using NCode.Cose.Options;

namespace NCode.Cose.Tests.Messages;

public class CoseCountersignaturesTests
{
    /// <summary>
    /// One <c>COSE_Countersignature</c> as hexadecimal text: the protected bucket holds EdDSA, the unprotected one the
    /// key identifier <c>11</c>, and the signature is <c>0102</c>.
    /// </summary>
    private const string OneCountersignature = "8343A10127A104423131420102";

    /// <summary>
    /// Decodes hexadecimal text into an encoded value.
    /// </summary>
    private static CoseValue Value(string hex) =>
        CoseValue.FromEncodedValue(
            BinaryTextEncoding.DecodeToArray(hex, BinaryTextFormat.HexUpper)
        );

    /// <summary>
    /// Creates an unprotected bucket with one parameter whose value is hexadecimal text.
    /// </summary>
    private static Dictionary<CoseLabel, CoseValue> Unprotected(long label, string hex) =>
        new() { [label] = Value(hex) };

    /// <summary>
    /// Decodes hexadecimal text into bytes.
    /// </summary>
    private static byte[] Hex(string hex) =>
        BinaryTextEncoding.DecodeToArray(hex, BinaryTextFormat.HexUpper);

    /// <summary>
    /// Encodes bytes as hexadecimal text.
    /// </summary>
    private static string ToHex(byte[] bytes) =>
        BinaryTextEncoding.EncodeToString(bytes, BinaryTextFormat.HexUpper);

    #region IsFullValue Tests

    [Fact]
    public void IsFullValue_ListOfTwo_IsTrue()
    {
        Assert.True(CoseCountersignatures.IsFullValue(Value("828340A0408340A040")));
    }

    [Fact]
    public void IsFullValue_SecondElementNotAMap_IsFalse()
    {
        Assert.False(CoseCountersignatures.IsFullValue(Value("83404040")));
    }

    #endregion

    #region ReadFull Tests

    [Fact]
    public void ReadFull_None_ReturnsNoLayer()
    {
        var layers = CoseCountersignatures.ReadFull(
            new Dictionary<CoseLabel, CoseValue>(),
            new CoseOptions()
        );

        Assert.Empty(layers);
    }

    [Fact]
    public void ReadFull_OneCountersignature_ReadsItsBuckets()
    {
        var unprotected = Unprotected(CoseHeaderLabels.Countersignature, OneCountersignature);

        var layers = CoseCountersignatures.ReadFull(unprotected, new CoseOptions());

        var layer = Assert.Single(layers);
        Assert.True(layer.Protected[CoseHeaderLabels.Algorithm].TryGetInt64(out var algorithm));
        Assert.Equal(-8, algorithm);
        Assert.True(layer.Unprotected[CoseHeaderLabels.KeyId].TryGetByteString(out var keyId));
        Assert.Equal(
            "3131",
            BinaryTextEncoding.EncodeToString(keyId.Span, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(
            "0102",
            BinaryTextEncoding.EncodeToString(layer.Third.Span, BinaryTextFormat.HexUpper)
        );
    }

    [Fact]
    public void ReadFull_ProtectedBucketNotAMap_ThrowsInvalidMessage()
    {
        var unprotected = Unprotected(CoseHeaderLabels.Countersignature, "834101A040");

        var exception = Assert.Throws<CoseException>(() =>
            CoseCountersignatures.ReadFull(unprotected, new CoseOptions())
        );

        Assert.Equal(CoseFailureCodes.InvalidMessage, exception.FailureCode);
    }

    [Fact]
    public void ReadFull_ArrayWithAnElementNotAnArray_ThrowsInvalidHeader()
    {
        var unprotected = Unprotected(
            CoseHeaderLabels.Countersignature,
            "82" + OneCountersignature + "01"
        );

        var exception = Assert.Throws<CoseException>(() =>
            CoseCountersignatures.ReadFull(unprotected, new CoseOptions())
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
        Assert.Equal(CoseCountersignatures.InvalidFullValueMessage, exception.Message);
    }

    #endregion

    #region WriteFull Tests

    [Fact]
    public void WriteFull_OneEntry_WritesItAlone()
    {
        var unprotected = Unprotected(CoseHeaderLabels.Countersignature, OneCountersignature);
        var layers = CoseCountersignatures.ReadFull(unprotected, new CoseOptions());
        var entry = CoseLayerEntry.From(layers[0]);

        var value = CoseCountersignatures.WriteFull([entry]);

        Assert.Equal(
            OneCountersignature,
            BinaryTextEncoding.EncodeToString(value.EncodedValue.Span, BinaryTextFormat.HexUpper)
        );
    }

    [Fact]
    public void WriteFull_TwoEntries_WritesAnArray()
    {
        var unprotected = Unprotected(CoseHeaderLabels.Countersignature, OneCountersignature);
        var layers = CoseCountersignatures.ReadFull(unprotected, new CoseOptions());
        var entry = CoseLayerEntry.From(layers[0]);

        var value = CoseCountersignatures.WriteFull([entry, entry]);

        var hex = BinaryTextEncoding.EncodeToString(
            value.EncodedValue.Span,
            BinaryTextFormat.HexUpper
        );
        Assert.StartsWith("82", hex, StringComparison.Ordinal);
        Assert.True(CoseCountersignatures.IsFullValue(value));
    }

    #endregion

    #region ReadAbbreviated Tests

    [Fact]
    public void ReadAbbreviated_ByteString_ReturnsIt()
    {
        var unprotected = Unprotected(CoseHeaderLabels.Countersignature0, "4101");

        var signature = CoseCountersignatures.ReadAbbreviated(unprotected);

        Assert.NotNull(signature);
        Assert.Equal([(byte)1], signature.Value.ToArray());
    }

    [Fact]
    public void ReadAbbreviated_NotAByteString_ThrowsInvalidHeader()
    {
        var unprotected = Unprotected(CoseHeaderLabels.Countersignature0, "01");

        var exception = Assert.Throws<CoseException>(() =>
            CoseCountersignatures.ReadAbbreviated(unprotected)
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
        Assert.Equal(CoseCountersignatures.InvalidAbbreviatedValueMessage, exception.Message);
    }

    #endregion

    #region ReadStandalone Tests

    [Fact]
    public void ReadStandalone_TaggedCountersignature_ReadsItsBuckets()
    {
        var layer = CoseCountersignatures.ReadStandalone(
            Hex(CoseVectors.StandaloneEncrypt0Countersignature),
            new CoseOptions()
        );

        Assert.True(layer.Protected[CoseHeaderLabels.Algorithm].TryGetInt64(out var algorithm));
        Assert.Equal(-8, algorithm);
        Assert.Equal("3131", ToHex(layer.KeyId?.ToArray() ?? []));
        Assert.Equal(64, layer.Third.Length);
    }

    [Theory]
    [InlineData("8340A040", CoseFailureCodes.UntaggedMessage)]
    [InlineData("D28340A040", CoseFailureCodes.UnsupportedMessageType)]
    [InlineData("D383404040", CoseFailureCodes.InvalidMessage)]
    [InlineData("D38340A04000", CoseFailureCodes.InvalidMessage)]
    [InlineData("D383", CoseFailureCodes.InvalidMessage)]
    [InlineData("D38340A10B8340A04040", CoseFailureCodes.InvalidHeader)]
    [InlineData("D38340A10C410140", CoseFailureCodes.InvalidHeader)]
    public void ReadStandalone_RefusedInput_ThrowsItsCode(string hex, string failureCode)
    {
        var exception = Assert.Throws<CoseException>(() =>
            CoseCountersignatures.ReadStandalone(Hex(hex), new CoseOptions())
        );

        Assert.Equal(failureCode, exception.FailureCode);
    }

    [Fact]
    public void ReadStandalone_OverTheSizeLimit_ThrowsLimitExceeded()
    {
        var options = new CoseOptions { MaxMessageSizeBytes = 4 };

        var exception = Assert.Throws<CoseException>(() =>
            CoseCountersignatures.ReadStandalone(Hex("D38340A040"), options)
        );

        Assert.Equal(CoseFailureCodes.LimitExceeded, exception.FailureCode);
    }

    #endregion

    #region WriteStandalone Tests

    [Fact]
    public void WriteStandalone_Entry_WritesTag19AroundTheCountersignature()
    {
        var layer = CoseCountersignatures.ReadStandalone(
            Hex(CoseVectors.StandaloneEncrypt0Countersignature),
            new CoseOptions()
        );

        var written = CoseCountersignatures.WriteStandalone(CoseLayerEntry.From(layer));

        Assert.Equal(CoseVectors.StandaloneEncrypt0Countersignature, ToHex(written));
    }

    #endregion

    #region Count Tests

    [Fact]
    public void Count_TwoCountersignatures_CountsBoth()
    {
        var parsed = CoseMessageReader.Read(
            BinaryTextEncoding.DecodeToArray(
                CoseVectors.CountersignedMac0Twice,
                BinaryTextFormat.HexUpper
            ),
            null,
            new CoseOptions()
        );

        Assert.Equal(2, CoseCountersignatures.Count(parsed, new CoseOptions()));
    }

    [Fact]
    public void Count_SignatureCountersignature_CountsIt()
    {
        var parsed = CoseMessageReader.Read(
            BinaryTextEncoding.DecodeToArray(
                CoseVectors.CountersignedSignature,
                BinaryTextFormat.HexUpper
            ),
            null,
            new CoseOptions()
        );

        Assert.Equal(1, CoseCountersignatures.Count(parsed, new CoseOptions()));
    }

    #endregion
}
