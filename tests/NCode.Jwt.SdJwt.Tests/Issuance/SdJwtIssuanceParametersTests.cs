// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jwt.SdJwt.Issuance;

namespace NCode.Jwt.SdJwt.Tests.Issuance;

// The options copy the disclosable paths when they are set (ADR-1686).
public sealed class SdJwtIssuanceParametersTests
{
    #region DisclosablePaths Property Tests

    [Fact]
    public async Task DisclosablePaths_WhenNull_ThrowsArgumentNullException()
    {
        await using var host = new SdJwtTestHost();
        var credentials = host.IssuerCredentials;
        var claims = JsonElement.Parse("{}");

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new SdJwtIssuanceParameters
            {
                SigningCredentials = credentials,
                Claims = claims,
                DisclosablePaths = null!,
            }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion
}
