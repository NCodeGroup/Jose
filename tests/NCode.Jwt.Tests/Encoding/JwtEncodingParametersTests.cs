// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Encoding;

namespace NCode.Jwt.Tests.Encoding;

// The parameters copy each collection when it is set (ADR-1686).
public sealed class JwtEncodingParametersTests
{
    #region ExtraPayloadClaims Property Tests

    [Fact]
    public void ExtraPayloadClaims_WhenTheCallersDictionaryChanges_KeepsTheClaimsItWasGiven()
    {
        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["given_name"] = "John",
        };
        var parameters = new JwtEncodingParameters { ExtraPayloadClaims = claims };

        claims["family_name"] = "Doe";

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("given_name", Assert.Single(parameters.ExtraPayloadClaims).Key);
    }

    #endregion
}
