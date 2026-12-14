// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Tests;

// See ADR-1641 decision 1.
public sealed class JoseClaimNamesTests
{
    #region Payload Tests

    [Theory]
    [InlineData(JoseClaimNames.Payload.SubId, "sub_id")]
    [InlineData(JoseClaimNames.Payload.Toe, "toe")]
    [InlineData(JoseClaimNames.Payload.Txn, "txn")]
    public void Payload_WhenASecurityEventClaimNameIsRead_IsItsWireName(
        string claimName,
        string expected
    )
    {
        Assert.Equal(expected, claimName);
    }

    #endregion
}
