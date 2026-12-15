// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// The parameters copy each collection when it is set (ADR-1686).
public sealed class JwtValidationParametersTests
{
    #region ValidSignatureAlgorithms Property Tests

    [Fact]
    public void ValidSignatureAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<string> algorithms = ["ES256"];
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = algorithms };

        algorithms.Add("HS256");

        Assert.NotNull(parameters.ValidSignatureAlgorithms);
        Assert.Equal("ES256", Assert.Single(parameters.ValidSignatureAlgorithms));
    }

    #endregion
}
