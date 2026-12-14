// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1641 decision 3.
public sealed class TrustedAudienceRequirementTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheAudiencesAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new TrustedAudienceRequirement(null!)
        );

        Assert.Equal("trustedAudiences", exception.ParamName);
    }

    #endregion

    #region TrustedAudiences Property Tests

    [Fact]
    public void TrustedAudiences_WhenTheSourceChangesAfterConstruction_KeepsTheAudiencesGiven()
    {
        List<string> audiences = ["s6BhdRkqt3"];
        var requirement = new TrustedAudienceRequirement(audiences);

        audiences.Add("https://other.example");

        var holdsTheAddedAudience = requirement.TrustedAudiences.Contains("https://other.example");

        Assert.False(holdsTheAddedAudience, "The requirement shares the source collection.");
    }

    #endregion
}
