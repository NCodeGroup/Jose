// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1684 decision 1.
public sealed class ProhibitedClaimRequirementTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheClaimNameIsNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new ProhibitedClaimRequirement(null!)
        );

        Assert.Equal("claimName", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheClaimNameIsEmpty_ThrowsArgumentException()
    {
        var exception = Assert.Throws<ArgumentException>(() => new ProhibitedClaimRequirement(""));

        Assert.Equal("claimName", exception.ParamName);
    }

    #endregion
}
