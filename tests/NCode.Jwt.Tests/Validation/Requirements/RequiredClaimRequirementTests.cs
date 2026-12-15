// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1684 decision 1.
public sealed class RequiredClaimRequirementTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheClaimNameIsNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new RequiredClaimRequirement(null!)
        );

        Assert.Equal("claimName", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheClaimNameIsEmpty_ThrowsArgumentException()
    {
        var exception = Assert.Throws<ArgumentException>(() => new RequiredClaimRequirement(""));

        Assert.Equal("claimName", exception.ParamName);
    }

    #endregion
}
