// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Messages;

namespace NCode.Cose.Tests.Messages;

public class CosePartialIvTests
{
    #region TryCreateNonce Tests

    [Fact]
    public void TryCreateNonce_RfcExample_ReturnsTheUnsentIv()
    {
        var created = CosePartialIv.TryCreateNonce(
            CoseTestKeys.Hex("89F52F65A1C5809300000000"),
            CoseTestKeys.Hex("61A7"),
            12,
            out var nonce
        );

        Assert.True(created);
        Assert.Equal(CoseTestKeys.Hex("89F52F65A1C58093000061A7"), nonce);
    }

    [Fact]
    public void TryCreateNonce_PartialIvOfTheNoncesSize_XorsEveryByte()
    {
        var created = CosePartialIv.TryCreateNonce(
            CoseTestKeys.Hex("0F0F"),
            CoseTestKeys.Hex("F0F1"),
            2,
            out var nonce
        );

        Assert.True(created);
        Assert.Equal(CoseTestKeys.Hex("FFFE"), nonce);
    }

    [Theory]
    [InlineData("89F52F65A1C58093000000", "61A7")]
    [InlineData("89F52F65A1C580930000000000", "61A7")]
    [InlineData("89F52F65A1C5809300000000", "")]
    [InlineData("89F52F65A1C5809300000000", "0089F52F65A1C5809300000000")]
    public void TryCreateNonce_SizesThatMakeNoNonce_ReturnsFalse(string baseIv, string partialIv)
    {
        var created = CosePartialIv.TryCreateNonce(
            CoseTestKeys.Hex(baseIv),
            CoseTestKeys.Hex(partialIv),
            12,
            out var nonce
        );

        Assert.False(created);
        Assert.Empty(nonce);
    }

    #endregion
}
