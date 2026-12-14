// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Validation;

namespace NCode.Cwt.Tests.Validation;

public class CwtValidationResultTests
{
    /// <summary>
    /// Creates a verified <c>COSE_Mac0</c> message with no content.
    /// </summary>
    private static CoseVerifiedMessage Message(CwtTestHost host) =>
        new()
        {
            MessageType = CoseMessageType.Mac0,
            Content = default,
            ProtectedHeaders = FrozenDictionary<CoseLabel, CoseValue>.Empty,
            UnprotectedHeaders = FrozenDictionary<CoseLabel, CoseValue>.Empty,
            Algorithm = CoseAlgorithms.HmacSha256,
            Key = host.Hmac(),
        };

    /// <summary>
    /// Creates an empty claims set.
    /// </summary>
    private static CwtClaimsSet Claims() =>
        new() { Claims = FrozenDictionary<CoseLabel, CoseValue>.Empty };

    #region Success Tests

    [Fact]
    public async Task Success_WithoutCountersignatures_HasNone()
    {
        await using var host = new CwtTestHost();

        var result = CwtValidationResult.Success(Claims(), Message(host), null);

        Assert.True(result.IsValid);
        Assert.Empty(result.Countersignatures);
    }

    [Fact]
    public async Task Success_WithCountersignatures_KeepsThem()
    {
        await using var host = new CwtTestHost();
        var countersignature = new CoseCountersignatureResult
        {
            Target = CoseCountersignatureTarget.Message,
            Index = 0,
            IsAbbreviated = false,
            FailureCode = CoseFailureCodes.KeyNotFound,
        };

        var result = CwtValidationResult.Success(Claims(), Message(host), null, [countersignature]);

        Assert.True(result.IsValid);
        Assert.Same(countersignature, Assert.Single(result.Countersignatures));
    }

    #endregion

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
