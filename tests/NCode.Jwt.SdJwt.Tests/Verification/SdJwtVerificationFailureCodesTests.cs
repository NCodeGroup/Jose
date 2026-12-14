// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.SdJwt.Verification;

namespace NCode.Jwt.SdJwt.Tests.Verification;

// See ADR-1653 decision 5.
public class SdJwtVerificationFailureCodesTests
{
    #region Credential Code Tests

    [Theory]
    [InlineData(SdJwtVerificationFailureCodes.InvalidCredentialType, "invalid_credential_type")]
    [InlineData(SdJwtVerificationFailureCodes.InvalidVctIntegrity, "invalid_vct_integrity")]
    [InlineData(SdJwtVerificationFailureCodes.VctIntegrityMismatch, "vct_integrity_mismatch")]
    public void CredentialCode_WhenRead_IsTheCodeTheDecisionNames(string code, string expected)
    {
        Assert.Equal(expected, code);
    }

    #endregion
}
