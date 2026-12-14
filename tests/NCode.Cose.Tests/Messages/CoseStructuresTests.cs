// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Messages;

namespace NCode.Cose.Tests.Messages;

public class CoseStructuresTests
{
    /// <summary>
    /// The 64-byte signature of the countersignature in the COSE working group's <c>signed-01</c> example, as
    /// hexadecimal text.
    /// </summary>
    private const string Signature =
        "77F3EACD11852C4BF9CB1D72FABE6B26FBA1D76092B2B5B7EC83B83557652264E69690DBC1172DDC0BF88411C0D25A507FDB247A20C40D5E245FABD3FC9EC106";

    /// <summary>
    /// The tag of the <c>COSE_Mac0</c> message of RFC 9338 Appendix A.6, as hexadecimal text.
    /// </summary>
    private const string Tag = "A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58";

    /// <summary>
    /// Decodes hexadecimal text into bytes.
    /// </summary>
    private static byte[] Hex(string hex) => CoseTestKeys.Hex(hex);

    /// <summary>
    /// Encodes bytes as upper-case hexadecimal text.
    /// </summary>
    private static string ToHex(byte[] bytes) =>
        BinaryTextEncoding.EncodeToString(bytes, BinaryTextFormat.HexUpper);

    /// <summary>
    /// Creates the message body as countersignatures cover it, from its protected bucket, its payload and its tag.
    /// </summary>
    private static CoseCountersignedLayer Countered(
        ReadOnlyMemory<byte> bodyProtected,
        ReadOnlyMemory<byte> payload,
        ReadOnlyMemory<byte>? otherField
    ) => new(CoseCountersignatureTarget.Message, bodyProtected, payload, otherField);

    #region Countersignature Tests

    [Fact]
    public void Countersignature_OverASignature_IsTheWorkingGroupStructure()
    {
        var countered = Countered(Hex("A10127"), Hex(Signature), null);

        var structure = CoseStructures.Countersignature(countered, Hex("A10127"), []);

        Assert.Equal(
            "8570436F756E7465725369676E617475726543A1012743A1012740584077F3EACD11852C4BF9CB1D72FABE6B26FBA1D76092B2B5B7EC83B83557652264E69690DBC1172DDC0BF88411C0D25A507FDB247A20C40D5E245FABD3FC9EC106",
            ToHex(structure)
        );
    }

    [Fact]
    public void Countersignature_WithATag_AddsTheOtherFields()
    {
        var countered = Countered(Hex("A10105"), Hex(CoseTestKeys.Content), Hex(Tag));

        var structure = CoseStructures.Countersignature(countered, Hex("A10127"), []);

        Assert.Equal(
            "8672436F756E7465725369676E6174757265563243A1010543A101274054546869732069732074686520636F6E74656E742E815820A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58",
            ToHex(structure)
        );
    }

    #endregion

    #region AbbreviatedCountersignature Tests

    // RFC 9338 gives no abbreviated structure, so each expectation here is written by hand from §3.3: the context, then
    // body_protected, external_aad and the payload as byte strings, and other_fields when the layer has a tag, with
    // sign_protected left out, as python-cwt and wolfCOSE write it (ADR-1655 decision 2).

    [Fact]
    public void AbbreviatedCountersignature_OverCiphertext_OmitsTheSignerBucket()
    {
        var ciphertext = CoseTestCbor.ReadContent(Hex(CoseVectors.V11Encrypt0));
        var countered = Countered(Hex("A10101"), ciphertext, null);

        var structure = CoseStructures.AbbreviatedCountersignature(countered, []);

        Assert.Equal(
            "8471436F756E7465725369676E61747572653043A1010140582460973A94BB2898009EE52ECFD9AB1DD25867374B162E2C03568B41F57C3CC16F9166250A",
            ToHex(structure)
        );
    }

    [Fact]
    public void AbbreviatedCountersignature_WithATag_UsesTheV2Context()
    {
        var countered = Countered(Hex("A10105"), Hex(CoseTestKeys.Content), Hex(Tag));

        var structure = CoseStructures.AbbreviatedCountersignature(countered, []);

        Assert.Equal(
            "8573436F756E7465725369676E617475726530563243A101054054546869732069732074686520636F6E74656E742E815820A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58",
            ToHex(structure)
        );
    }

    #endregion
}
