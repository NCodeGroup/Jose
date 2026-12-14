// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.Validation;

// See ADR-1638.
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
}
