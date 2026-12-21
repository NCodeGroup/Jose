// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1710.
public sealed class ReplicatedClaimRequirementTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheClaimNameIsNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new ReplicatedClaimRequirement(null!)
        );

        Assert.Equal("claimName", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheClaimNameIsEmpty_ThrowsArgumentException()
    {
        var exception = Assert.Throws<ArgumentException>(() => new ReplicatedClaimRequirement(""));

        Assert.Equal("claimName", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheClaimNameIsGiven_KeepsIt()
    {
        var requirement = new ReplicatedClaimRequirement(JoseClaimNames.Payload.Iss);

        Assert.Equal(JoseClaimNames.Payload.Iss, requirement.ClaimName);
    }

    #endregion
}
