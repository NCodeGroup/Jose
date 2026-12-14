// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1643 decision 5 and ADR-1644.
public sealed class AnyRequiredClaimRequirementTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheClaimNamesAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new AnyRequiredClaimRequirement(null!)
        );

        Assert.Equal("claimNames", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheClaimNamesAreEmpty_ThrowsArgumentException()
    {
        var exception = Assert.Throws<ArgumentException>(() => new AnyRequiredClaimRequirement([]));

        Assert.Equal("claimNames", exception.ParamName);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void Constructor_WhenAClaimNameIsNullOrEmpty_ThrowsArgumentException(string? claimName)
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            new AnyRequiredClaimRequirement(["sub", claimName!])
        );

        Assert.Equal("claimNames", exception.ParamName);
    }

    #endregion

    #region ClaimNames Property Tests

    [Fact]
    public void ClaimNames_WhenTheSourceChangesAfterConstruction_KeepsTheNamesGiven()
    {
        List<string> claimNames = ["sub", "sid"];
        var requirement = new AnyRequiredClaimRequirement(claimNames);

        claimNames.Add("other");

        Assert.Equal<string>(["sub", "sid"], requirement.ClaimNames);
    }

    #endregion
}
