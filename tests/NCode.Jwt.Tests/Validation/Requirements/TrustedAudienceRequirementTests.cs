// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1641 decision 3 and ADR-1682 decision 1.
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

    [Fact]
    public void Constructor_WhenTheAudiencesAreEmpty_ThrowsArgumentException()
    {
        var exception = Assert.Throws<ArgumentException>(() => new TrustedAudienceRequirement([]));

        Assert.Equal("trustedAudiences", exception.ParamName);
        Assert.StartsWith("No trusted audience is given.", exception.Message);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Constructor_WhenAnAudienceIsNullOrEmpty_ThrowsArgumentException(string? audience)
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            new TrustedAudienceRequirement(["s6BhdRkqt3", audience!])
        );

        Assert.Equal("trustedAudiences", exception.ParamName);
        Assert.StartsWith("A trusted audience is null or empty.", exception.Message);
    }

    [Fact]
    public void Constructor_WhenTheAudiencesEmptyAfterOneRead_KeepsTheAudiencesOfThatRead()
    {
        var audiences = new EmptiedAfterOneReadCollection("s6BhdRkqt3");

        var requirement = new TrustedAudienceRequirement(audiences);

        Assert.Equal(["s6BhdRkqt3"], requirement.TrustedAudiences);
    }

    #endregion

    #region TrustedAudiences Property Tests

    [Fact]
    public void TrustedAudiences_WhenTheAudiencesAreNotEmpty_KeepsEachAudienceGiven()
    {
        var requirement = new TrustedAudienceRequirement(["s6BhdRkqt3", "https://api.example"]);

        string[] kept = [.. requirement.TrustedAudiences.Order(StringComparer.Ordinal)];

        Assert.Equal(["https://api.example", "s6BhdRkqt3"], kept);
    }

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
