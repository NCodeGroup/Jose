// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

/// <summary>
/// Tests the <see cref="JwtValidationResult"/> class.
/// </summary>
public sealed class JwtValidationResultTests
{
    #region FailureReason Property Tests

    [Fact]
    public void FailureReason_WhenARequirementFails_IsTheReasonsTheValidatorJoined()
    {
        const string reason = "The token's 'aud' claim names no valid audience.";
        var parameters = new JwtValidationParameters();
        var exception = new JwtValidationException(reason)
        {
            FailureCode = JwtValidationFailureCodes.InvalidAudience,
        };

        var result = JwtValidationResult.Fail(
            parameters,
            parameters.PropertyBag,
            "token",
            exception
        );

        Assert.False(result.IsValid);
        Assert.Equal(reason, result.FailureReason);
        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public void FailureReason_WhenAnotherExceptionCausedTheFailure_IsItsMessage()
    {
        const string reason = "The key source could not answer.";
        var parameters = new JwtValidationParameters();
        var exception = new InvalidOperationException(reason);

        var result = JwtValidationResult.Fail(
            parameters,
            parameters.PropertyBag,
            "token",
            exception
        );

        Assert.Equal(reason, result.FailureReason);
        Assert.Equal(JwtValidationFailureCodes.InvalidToken, result.FailureCode);
    }

    #endregion
}
