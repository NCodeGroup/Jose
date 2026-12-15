// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1684 decision 1.
public sealed class AuthorizedPartyRequirementTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheAuthorizedPartyIsNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new AuthorizedPartyRequirement(null!)
        );

        Assert.Equal("authorizedParty", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheAuthorizedPartyIsEmpty_ThrowsArgumentException()
    {
        var exception = Assert.Throws<ArgumentException>(() => new AuthorizedPartyRequirement(""));

        Assert.Equal("authorizedParty", exception.ParamName);
    }

    #endregion
}
