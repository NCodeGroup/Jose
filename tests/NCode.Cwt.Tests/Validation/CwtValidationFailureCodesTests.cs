// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose;
using NCode.Cwt.Validation;
using NCode.Jwt.Validation;

namespace NCode.Cwt.Tests.Validation;

public class CwtValidationFailureCodesTests
{
    #region SharedCode Tests

    [Theory]
    [InlineData(CwtValidationFailureCodes.InvalidToken, JwtValidationFailureCodes.InvalidToken)]
    [InlineData(
        CwtValidationFailureCodes.InvalidTokenType,
        JwtValidationFailureCodes.InvalidTokenType
    )]
    [InlineData(CwtValidationFailureCodes.InvalidClaim, JwtValidationFailureCodes.InvalidClaim)]
    [InlineData(CwtValidationFailureCodes.InvalidIssuer, JwtValidationFailureCodes.InvalidIssuer)]
    [InlineData(
        CwtValidationFailureCodes.InvalidAudience,
        JwtValidationFailureCodes.InvalidAudience
    )]
    [InlineData(CwtValidationFailureCodes.Expired, JwtValidationFailureCodes.Expired)]
    [InlineData(CwtValidationFailureCodes.NotYetValid, JwtValidationFailureCodes.NotYetValid)]
    [InlineData(
        CwtValidationFailureCodes.InvalidLifetime,
        JwtValidationFailureCodes.InvalidLifetime
    )]
    [InlineData(CwtValidationFailureCodes.InvalidSubject, JwtValidationFailureCodes.InvalidSubject)]
    [InlineData(
        CwtValidationFailureCodes.InvalidStatusList,
        JwtValidationFailureCodes.InvalidStatusList
    )]
    [InlineData(
        CwtValidationFailureCodes.StatusListTooLarge,
        JwtValidationFailureCodes.StatusListTooLarge
    )]
    [InlineData(
        CwtValidationFailureCodes.StatusIndexOutOfRange,
        JwtValidationFailureCodes.StatusIndexOutOfRange
    )]
    [InlineData(
        CwtValidationFailureCodes.InvalidStatusReference,
        JwtValidationFailureCodes.InvalidStatusReference
    )]
    [InlineData(
        CwtValidationFailureCodes.StatusListUnavailable,
        JwtValidationFailureCodes.StatusListUnavailable
    )]
    [InlineData(
        CwtValidationFailureCodes.StatusListRejected,
        JwtValidationFailureCodes.StatusListRejected
    )]
    [InlineData(CwtValidationFailureCodes.TokenRevoked, JwtValidationFailureCodes.TokenRevoked)]
    [InlineData(CwtValidationFailureCodes.TokenSuspended, JwtValidationFailureCodes.TokenSuspended)]
    [InlineData(
        CwtValidationFailureCodes.TokenStatusRefused,
        JwtValidationFailureCodes.TokenStatusRefused
    )]
    [InlineData(
        CoseFailureCodes.AlgorithmNotPermitted,
        JwtValidationFailureCodes.AlgorithmNotPermitted
    )]
    [InlineData(CoseFailureCodes.KeyNotFound, JwtValidationFailureCodes.KeyNotFound)]
    [InlineData(CoseFailureCodes.InvalidSignature, JwtValidationFailureCodes.InvalidSignature)]
    [InlineData(CoseFailureCodes.DecryptionFailed, JwtValidationFailureCodes.DecryptionFailed)]
    [InlineData(CoseFailureCodes.InvalidCertificate, JwtValidationFailureCodes.InvalidCertificate)]
    public void SharedCode_EqualsTheJwtValidatorCode(string cwtOrCoseCode, string jwtCode)
    {
        Assert.Equal(jwtCode, cwtOrCoseCode);
    }

    #endregion
}
