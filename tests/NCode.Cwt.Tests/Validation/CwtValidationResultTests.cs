// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cwt.Validation;

namespace NCode.Cwt.Tests.Validation;

public class CwtValidationResultTests
{
    #region Fail Tests

    [Fact]
    public void Fail_EmptyReason_Throws()
    {
        Assert.Throws<ArgumentException>(() =>
            CwtValidationResult.Fail(CwtValidationFailureCodes.InvalidToken, "")
        );
    }

    [Fact]
    public void Fail_EmptyCode_Throws()
    {
        Assert.Throws<ArgumentException>(() =>
            CwtValidationResult.Fail("", "The token is refused.")
        );
    }

    [Fact]
    public void Fail_CodeAndReason_IsNotValid()
    {
        var result = CwtValidationResult.Fail(
            CwtValidationFailureCodes.InvalidToken,
            "The token is refused."
        );

        Assert.False(result.IsValid);
        Assert.Equal(CwtValidationFailureCodes.InvalidToken, result.FailureCode);
        Assert.Equal("The token is refused.", result.FailureReason);
    }

    [Fact]
    public void Fail_CodeAndReason_HasNoException()
    {
        var result = CwtValidationResult.Fail(
            CwtValidationFailureCodes.InvalidToken,
            "The token is refused."
        );

        Assert.Null(result.Exception);
    }

    [Fact]
    public void Fail_CodeReasonAndException_KeepsTheException()
    {
        var exception = new InvalidOperationException();

        var result = CwtValidationResult.Fail(
            CwtValidationFailureCodes.StatusListUnavailable,
            "The status was not checked.",
            exception
        );

        Assert.False(result.IsValid);
        Assert.Equal(CwtValidationFailureCodes.StatusListUnavailable, result.FailureCode);
        Assert.Equal("The status was not checked.", result.FailureReason);
        Assert.Same(exception, result.Exception);
    }

    [Fact]
    public void Fail_NullException_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            CwtValidationResult.Fail(
                CwtValidationFailureCodes.StatusListUnavailable,
                "The status was not checked.",
                null!
            )
        );

        Assert.Equal("exception", exception.ParamName);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Fail_ExceptionWithoutCode_ThrowsArgumentException(string? failureCode)
    {
        var exception = Assert.ThrowsAny<ArgumentException>(() =>
            CwtValidationResult.Fail(
                failureCode!,
                "The status was not checked.",
                new InvalidOperationException()
            )
        );

        Assert.Equal("failureCode", exception.ParamName);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Fail_ExceptionWithoutReason_ThrowsArgumentException(string? failureReason)
    {
        var exception = Assert.ThrowsAny<ArgumentException>(() =>
            CwtValidationResult.Fail(
                CwtValidationFailureCodes.StatusListUnavailable,
                failureReason!,
                new InvalidOperationException()
            )
        );

        Assert.Equal("failureReason", exception.ParamName);
    }

    #endregion
}
