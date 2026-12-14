// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Profiles;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1641 decision 1.
public sealed class ClientAssertionTypesTests
{
    #region JwtBearer Tests

    [Fact]
    public void JwtBearer_WhenRead_IsTheJwtBearerClientAssertionType()
    {
        Assert.Equal(
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ClientAssertionTypes.JwtBearer
        );
    }

    #endregion
}
