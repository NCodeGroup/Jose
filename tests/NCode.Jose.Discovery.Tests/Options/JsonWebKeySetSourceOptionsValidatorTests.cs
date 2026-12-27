// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Options;

namespace NCode.Jose.Discovery.Tests.Options;

/// <summary>
/// Provides unit tests for the <see cref="JsonWebKeySetSourceOptionsValidator"/> class.
/// </summary>
public class JsonWebKeySetSourceOptionsValidatorTests
{
    private static JsonWebKeySetSourceOptionsValidator Validator { get; } = new();

    #region Validate Tests

    [Fact]
    public void Validate_WhenTheAddressIsAbsoluteHttps_Succeeds()
    {
        var options = new JsonWebKeySetSourceOptions { Address = "https://issuer.example/jwks" };

        var result = Validator.Validate("issuer", options);

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("http://issuer.example/jwks")]
    [InlineData("https://user@issuer.example/jwks")]
    public void Validate_WhenTheAddressIsRefused_FailsNamingTheSourceAndTheCode(string? address)
    {
        var options = new JsonWebKeySetSourceOptions { Address = address };

        var result = Validator.Validate("issuer", options);

        Assert.True(result.Failed);
        Assert.NotNull(result.FailureMessage);
        Assert.Contains("'issuer'", result.FailureMessage);
        Assert.Contains("address_refused", result.FailureMessage);
    }

    [Fact]
    public void Validate_WhenALoopbackHttpAddressIsAllowedWithThePrivateNetwork_Succeeds()
    {
        var options = new JsonWebKeySetSourceOptions
        {
            Address = "http://localhost:5000/jwks",
            AllowPrivateNetwork = true,
            AllowLoopbackHttp = true,
        };

        var result = Validator.Validate("issuer", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenLoopbackHttpIsAllowedWithoutThePrivateNetwork_FailsNamingBothOptions()
    {
        var options = new JsonWebKeySetSourceOptions
        {
            Address = "http://localhost:5000/jwks",
            AllowLoopbackHttp = true,
        };

        var result = Validator.Validate("issuer", options);

        Assert.True(result.Failed);
        Assert.NotNull(result.FailureMessage);
        Assert.Contains("JsonWebKeySetSourceOptions.AllowLoopbackHttp", result.FailureMessage);
        Assert.Contains("AllowPrivateNetwork", result.FailureMessage);
    }

    [Theory]
    [InlineData("http://issuer.example/jwks")]
    [InlineData("http://10.0.0.1/jwks")]
    public void Validate_WhenLoopbackHttpIsAllowedAndTheHostIsNotLoopback_FailsWithTheCode(
        string address
    )
    {
        var options = new JsonWebKeySetSourceOptions
        {
            Address = address,
            AllowPrivateNetwork = true,
            AllowLoopbackHttp = true,
        };

        var result = Validator.Validate("issuer", options);

        Assert.True(result.Failed);
        Assert.NotNull(result.FailureMessage);
        Assert.Contains("address_refused", result.FailureMessage);
        Assert.DoesNotContain(address, result.FailureMessage);
    }

    #endregion
}
