// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.StatusLists;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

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

    #region TokenProfileCode Tests

    // See ADR-1644 decision 2.
    [Theory]
    [InlineData(JwtValidationFailureCodes.MissingRequiredClaim, "missing_required_claim")]
    [InlineData(JwtValidationFailureCodes.ProhibitedClaim, "prohibited_claim")]
    [InlineData(JwtValidationFailureCodes.InvalidSubject, "invalid_subject")]
    [InlineData(JwtValidationFailureCodes.InvalidClientId, "invalid_client_id")]
    [InlineData(JwtValidationFailureCodes.InvalidAuthorizedParty, "invalid_authorized_party")]
    [InlineData(JwtValidationFailureCodes.InvalidNonce, "invalid_nonce")]
    [InlineData(JwtValidationFailureCodes.InvalidAuthTime, "invalid_auth_time")]
    [InlineData(JwtValidationFailureCodes.InvalidAcr, "invalid_acr")]
    [InlineData(JwtValidationFailureCodes.InvalidAccessTokenHash, "invalid_at_hash")]
    [InlineData(JwtValidationFailureCodes.InvalidCodeHash, "invalid_c_hash")]
    [InlineData(JwtValidationFailureCodes.InvalidEvents, "invalid_events")]
    public void TokenProfileCode_WhenRead_IsTheCodeTheDecisionNames(string code, string expected)
    {
        Assert.Equal(expected, code);
    }

    #endregion

    #region InvalidReplicatedClaim Property Tests

    // See ADR-1710.
    [Fact]
    public void InvalidReplicatedClaim_WhenRead_IsTheCodeTheDecisionNames()
    {
        Assert.Equal("invalid_replicated_claim", JwtValidationFailureCodes.InvalidReplicatedClaim);
    }

    #endregion
}
