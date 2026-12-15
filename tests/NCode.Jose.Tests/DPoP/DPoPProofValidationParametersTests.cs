// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.DPoP;

namespace NCode.Jose.Tests.DPoP;

// The parameters copy the allowed algorithms when they are set (ADR-1686).
public sealed class DPoPProofValidationParametersTests
{
    #region AllowedAlgorithms Property Tests

    [Fact]
    public void AllowedAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<string> algorithms = ["ES256"];
        var parameters = new DPoPProofValidationParameters
        {
            HttpMethod = "GET",
            HttpUri = "https://resource.example/",
            AllowedAlgorithms = algorithms,
            Lifetime = TimeSpan.FromMinutes(1),
        };

        algorithms.Add("PS256");

        Assert.Equal("ES256", Assert.Single(parameters.AllowedAlgorithms));
    }

    [Fact]
    public void AllowedAlgorithms_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new DPoPProofValidationParameters
            {
                HttpMethod = "GET",
                HttpUri = "https://resource.example/",
                AllowedAlgorithms = null!,
                Lifetime = TimeSpan.FromMinutes(1),
            }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion
}
