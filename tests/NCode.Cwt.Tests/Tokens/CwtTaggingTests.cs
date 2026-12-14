// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose;
using NCode.Cwt.Tokens;

namespace NCode.Cwt.Tests.Tokens;

// See ADR-1410.
public class CwtTaggingTests
{
    /// <summary>
    /// Encodes bytes as upper-case hexadecimal text.
    /// </summary>
    private static string ToHex(ReadOnlySpan<byte> bytes) =>
        BinaryTextEncoding.EncodeToString(bytes, BinaryTextFormat.HexUpper);

    #region RemoveTag Tests

    [Fact]
    public void RemoveTag_TaggedToken_ReturnsTheMessage()
    {
        var message = CwtTagging.RemoveTag(CwtTestHost.Hex("D83DD28440A0F640"));

        Assert.Equal("D28440A0F640", ToHex(message.Span));
    }

    [Theory]
    [InlineData("D28440A0F640")]
    [InlineData("8440A0F640")]
    public void RemoveTag_TokenWithoutTheCwtTag_ReturnsTheToken(string hex)
    {
        var message = CwtTagging.RemoveTag(CwtTestHost.Hex(hex));

        Assert.Equal(hex, ToHex(message.Span));
    }

    [Fact]
    public void RemoveTag_TruncatedTag_ThrowsInvalidMessage()
    {
        var exception = Assert.Throws<CoseException>(() =>
            CwtTagging.RemoveTag(CwtTestHost.Hex("D8"))
        );

        Assert.Equal(CoseFailureCodes.InvalidMessage, exception.FailureCode);
    }

    #endregion

    #region AddTag Tests

    [Fact]
    public void AddTag_Message_WritesTag61First()
    {
        var token = CwtTagging.AddTag(CwtTestHost.Hex("D28440A0F640"));

        Assert.Equal("D83DD28440A0F640", ToHex(token));
    }

    #endregion
}
