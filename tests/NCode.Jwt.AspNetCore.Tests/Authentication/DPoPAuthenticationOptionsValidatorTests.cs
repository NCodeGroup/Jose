// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.AspNetCore.Authentication;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore.Tests.Authentication;

public class DPoPAuthenticationOptionsValidatorTests
{
    private static DPoPAuthenticationOptions CreateStatedOptions()
    {
        var options = new DPoPAuthenticationOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
        options.ValidationParameters.ValidateIssuer("https://issuer.example");
        options.ValidationParameters.ValidateAudience("https://api.example");
        options.ValidationParameters.ValidateTokenLifeTime();
        options.ProofAlgorithms = ["ES256", "PS256"];
        return options;
    }

    #region Validate Tests

    [Fact]
    public void Validate_WhenTheOptionsAreStated_Succeeds()
    {
        var options = CreateStatedOptions();

        var result = new DPoPAuthenticationOptionsValidator().Validate("DPoP", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenNothingIsStated_FailsForEachMissingPart()
    {
        var options = new DPoPAuthenticationOptions();

        var result = new DPoPAuthenticationOptionsValidator().Validate("DPoP", options);

        Assert.True(result.Failed);
        Assert.Equal(5, result.Failures.Count());
        Assert.All(result.Failures, failure =>
            Assert.StartsWith("The DPoP authentication scheme 'DPoP' states no ", failure)
        );
    }

    [Fact]
    public void Validate_WhenNoProofAlgorithms_FailsNamingThem()
    {
        var options = CreateStatedOptions();
        options.ProofAlgorithms = [];

        var result = new DPoPAuthenticationOptionsValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ProofAlgorithms", failure);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ES256 PS256")]
    [InlineData("ES\"256")]
    [InlineData("ES\\256")]
    [InlineData("ES\t256")]
    [InlineData("ES256\u00e9")]
    public void Validate_WhenAProofAlgorithmIsNotFitForAQuotedValue_FailsNamingThem(
        string algorithm
    )
    {
        var options = CreateStatedOptions();
        options.ProofAlgorithms = [algorithm, "ES256"];

        var result = new DPoPAuthenticationOptionsValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ProofAlgorithms", failure);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(3601)]
    public void Validate_WhenTheProofLifetimeIsOutOfRange_FailsNamingIt(int seconds)
    {
        var options = CreateStatedOptions();
        options.ProofLifetime = TimeSpan.FromSeconds(seconds);

        var result = new DPoPAuthenticationOptionsValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ProofLifetime", failure);
    }

    [Fact]
    public void Validate_WhenTheProofLifetimeIsOneHour_Succeeds()
    {
        var options = CreateStatedOptions();
        options.ProofLifetime = TimeSpan.FromHours(1);

        var result = new DPoPAuthenticationOptionsValidator().Validate("DPoP", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenNoIssuer_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r =>
            r is ClaimValueRequirement { ClaimName: "iss" }
        );

        var result = new DPoPAuthenticationOptionsValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateIssuer", failure);
    }

    #endregion
}
