// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See project-template ADR-0146 decision 2 (no secret in a ToString result) and ADR-1645 decision 2 (a safe default).
public sealed class TokenHashRequirementTests
{
    private static TokenHashRequirement CreateRequirement() =>
        new(
            "at_hash",
            "jHkWEdUXMU1BwAsC4vtUsZwnNg",
            JwtValidationFailureCodes.InvalidAccessTokenHash
        );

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
