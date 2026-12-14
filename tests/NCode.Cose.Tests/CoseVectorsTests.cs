// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Cose.Tests;

public class CoseVectorsTests
{
    #region Inspect Tests

    [Theory]
    [InlineData(CoseVectors.CountersignedSign, CoseMessageType.Sign)]
    [InlineData(CoseVectors.CountersignedSign1, CoseMessageType.Sign1)]
    [InlineData(CoseVectors.CountersignedEncrypt0, CoseMessageType.Encrypt0)]
    [InlineData(CoseVectors.CountersignedMac, CoseMessageType.Mac)]
    [InlineData(CoseVectors.CountersignedMac0, CoseMessageType.Mac0)]
    [InlineData(CoseVectors.SignForCountersignature, CoseMessageType.Sign)]
    [InlineData(CoseVectors.CountersignedSignature, CoseMessageType.Sign)]
    [InlineData(CoseVectors.SignatureCountersignatureOnBody, CoseMessageType.Sign)]
    [InlineData(CoseVectors.CountersignatureFromAnotherMessage, CoseMessageType.Encrypt)]
    [InlineData(CoseVectors.CountersignedMac0Twice, CoseMessageType.Mac0)]
    [InlineData(CoseVectors.AbbreviatedEncrypt0, CoseMessageType.Encrypt0)]
    [InlineData(CoseVectors.AbbreviatedMac0, CoseMessageType.Mac0)]
    public async Task Inspect_CountersignatureVector_ReadsItsType(string hex, CoseMessageType type)
    {
        await using var host = new CoseTestHost();

        var info = host.Serializer.Inspect(CoseTestKeys.Hex(hex), null);

        Assert.Equal(type, info.MessageType);
    }

    #endregion
}
