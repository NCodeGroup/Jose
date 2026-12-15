// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.SdJwt.Verification;

namespace NCode.Jwt.SdJwt.Tests.Verification;

// The requirement copies the signature algorithms when they are set (ADR-1686).
public sealed class SdJwtKeyBindingRequirementTests
{
    #region ValidSignatureAlgorithms Property Tests

    [Fact]
    public void ValidSignatureAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<string> algorithms = ["ES256"];
        var requirement = new SdJwtKeyBindingRequirement
        {
            Audience = "https://verifier.example",
            Nonce = "1234567890",
            ValidSignatureAlgorithms = algorithms,
            MaxAge = TimeSpan.FromMinutes(5),
        };

        algorithms.Add("PS256");

        Assert.Equal("ES256", Assert.Single(requirement.ValidSignatureAlgorithms));
    }

    [Fact]
    public void ValidSignatureAlgorithms_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new SdJwtKeyBindingRequirement
            {
                Audience = "https://verifier.example",
                Nonce = "1234567890",
                ValidSignatureAlgorithms = null!,
                MaxAge = TimeSpan.FromMinutes(5),
            }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion
}
