// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See project-template ADR-0146 decision 2 (no secret in a ToString result), ADR-1645 decision 2 (a safe default) and
// ADR-1684 decision 1 (no null or empty string).
public sealed class TokenHashRequirementTests
{
    private static TokenHashRequirement CreateRequirement() =>
        new(
            "at_hash",
            "jHkWEdUXMU1BwAsC4vtUsZwnNg",
            JwtValidationFailureCodes.InvalidAccessTokenHash
        );

    #region Constructor Tests

    [Theory]
    [InlineData(null, "access-token", "invalid_at_hash", "claimName")]
    [InlineData("at_hash", null, "invalid_at_hash", "value")]
    [InlineData("at_hash", "access-token", null, "failureCode")]
    public void Constructor_WhenAStringIsNull_ThrowsArgumentNullException(
        string? claimName,
        string? value,
        string? failureCode,
        string paramName
    )
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new TokenHashRequirement(claimName!, value!, failureCode!)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Theory]
    [InlineData("", "access-token", "invalid_at_hash", "claimName")]
    [InlineData("at_hash", "", "invalid_at_hash", "value")]
    [InlineData("at_hash", "access-token", "", "failureCode")]
    public void Constructor_WhenAStringIsEmpty_ThrowsArgumentException(
        string claimName,
        string value,
        string failureCode,
        string paramName
    )
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            new TokenHashRequirement(claimName, value, failureCode)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    #endregion

    #region ToString Tests

    [Fact]
    public void ToString_WhenCalled_LeavesOutTheValue()
    {
        var requirement = CreateRequirement();

        var text = requirement.ToString();

        Assert.DoesNotContain("jHkWEdUXMU1BwAsC4vtUsZwnNg", text, StringComparison.Ordinal);
    }

    [Fact]
    public void ToString_WhenCalled_NamesTheClaim()
    {
        var requirement = CreateRequirement();

        var text = requirement.ToString();

        Assert.Contains("ClaimName = at_hash", text, StringComparison.Ordinal);
    }

    #endregion

    #region RequireClaim Property Tests

    [Fact]
    public void RequireClaim_WhenNotSet_IsTrue()
    {
        var requirement = CreateRequirement();

        Assert.True(requirement.RequireClaim, "RequireClaim defaults to the permissive value.");
    }

    #endregion
}
