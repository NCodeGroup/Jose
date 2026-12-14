// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.StatusLists;

namespace NCode.Jwt.Validation;

public sealed class JwtValidationFailureCodesTests
{
    #region StatusListCode Tests

    [Theory]
    [InlineData(
        JwtValidationFailureCodes.InvalidStatusList,
        StatusListFailureCodes.InvalidStatusList
    )]
    [InlineData(
        JwtValidationFailureCodes.StatusListTooLarge,
        StatusListFailureCodes.StatusListTooLarge
    )]
    [InlineData(
        JwtValidationFailureCodes.StatusIndexOutOfRange,
        StatusListFailureCodes.StatusIndexOutOfRange
    )]
    public void StatusListCode_WhenCompared_EqualsItsStatusListFailureCodesTwin(
        string jwtCode,
        string statusListCode
    )
    {
        Assert.Equal(statusListCode, jwtCode);
    }

    #endregion

    #region RequestObjectCode Tests

    [Theory]
    [InlineData(JwtValidationFailureCodes.InvalidClientId, "invalid_client_id")]
    [InlineData(JwtValidationFailureCodes.ProhibitedClaim, "prohibited_claim")]
    public void RequestObjectCode_WhenRead_IsItsWireValue(string code, string expected)
    {
        Assert.Equal(expected, code);
    }

    #endregion
}
