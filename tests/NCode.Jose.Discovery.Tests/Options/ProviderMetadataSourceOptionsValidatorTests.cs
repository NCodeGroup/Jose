// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Options;

namespace NCode.Jose.Discovery.Tests.Options;

/// <summary>
/// Provides unit tests for the <see cref="ProviderMetadataSourceOptionsValidator"/> class.
/// </summary>
public class ProviderMetadataSourceOptionsValidatorTests
{
    private static ProviderMetadataSourceOptionsValidator Validator { get; } = new();

    #region Validate Tests

    [Fact]
    public void Validate_WhenOnlyTheIssuerIsSet_SucceedsWithTheOpenIdKind()
    {
        var options = new ProviderMetadataSourceOptions { Issuer = "https://issuer.example" };

        var result = Validator.Validate("provider", options);

        Assert.True(result.Succeeded);
        Assert.Equal(ProviderMetadataKinds.OpenIdConfiguration, options.Kind);
    }

    [Fact]
    public void Validate_WhenEveryOptionIsAcceptable_Succeeds()
    {
        var options = new ProviderMetadataSourceOptions
        {
            Issuer = "https://issuer.example/tenant",
            Kind = ProviderMetadataKinds.OAuthAuthorizationServer,
            MetadataAddress = "https://metadata.example/issuer.json?tenant=1",
        };

        var result = Validator.Validate("provider", options);

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("http://issuer.example")]
    [InlineData("https://issuer.example/?tenant=1")]
    [InlineData("https://user@issuer.example")]
    public void Validate_WhenTheIssuerIsRefused_FailsNamingTheSourceAndTheCode(string? issuer)
    {
        var options = new ProviderMetadataSourceOptions { Issuer = issuer };

        var result = Validator.Validate("provider", options);

        Assert.True(result.Failed);
        Assert.NotNull(result.FailureMessage);
        Assert.Contains("ProviderMetadataSourceOptions.Issuer", result.FailureMessage);
        Assert.Contains("'provider'", result.FailureMessage);
        Assert.Contains("address_refused", result.FailureMessage);
    }

    [Theory]
    [InlineData("")]
    [InlineData("a/b")]
    public void Validate_WhenTheKindIsNotOnePathSegment_FailsNamingTheKind(string kind)
    {
        var options = new ProviderMetadataSourceOptions
        {
            Issuer = "https://issuer.example",
            Kind = kind,
        };

        var result = Validator.Validate("provider", options);

        Assert.True(result.Failed);
        Assert.NotNull(result.FailureMessage);
        Assert.Contains("ProviderMetadataSourceOptions.Kind", result.FailureMessage);
        Assert.Contains("'provider'", result.FailureMessage);
    }

    [Fact]
    public void Validate_WhenTheMetadataAddressIsHttp_FailsNamingTheAddressAndTheCode()
    {
        var options = new ProviderMetadataSourceOptions
        {
            Issuer = "https://issuer.example",
            MetadataAddress = "http://issuer.example/.well-known/openid-configuration",
        };

        var result = Validator.Validate("provider", options);

        Assert.True(result.Failed);
        Assert.NotNull(result.FailureMessage);
        Assert.Contains("ProviderMetadataSourceOptions.MetadataAddress", result.FailureMessage);
        Assert.Contains("address_refused", result.FailureMessage);
        Assert.DoesNotContain("http://issuer.example", result.FailureMessage);
    }

    [Fact]
    public void Validate_WhenALoopbackHttpIssuerIsAllowedWithThePrivateNetwork_Succeeds()
    {
        var options = new ProviderMetadataSourceOptions
        {
            Issuer = "http://localhost:5000",
            MetadataAddress = "http://127.0.0.1:5000/.well-known/openid-configuration",
            AllowPrivateNetwork = true,
            AllowLoopbackHttp = true,
        };

        var result = Validator.Validate("provider", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenLoopbackHttpIsAllowedWithoutThePrivateNetwork_FailsNamingBothOptions()
    {
        var options = new ProviderMetadataSourceOptions
        {
            Issuer = "http://localhost:5000",
            AllowLoopbackHttp = true,
        };

        var result = Validator.Validate("provider", options);

        Assert.True(result.Failed);
        Assert.NotNull(result.FailureMessage);
        Assert.Contains("ProviderMetadataSourceOptions.AllowLoopbackHttp", result.FailureMessage);
        Assert.Contains("AllowPrivateNetwork", result.FailureMessage);
    }

    [Fact]
    public void Validate_WhenLoopbackHttpIsAllowedAndTheIssuerIsNotLoopback_FailsWithTheCode()
    {
        var options = new ProviderMetadataSourceOptions
        {
            Issuer = "http://issuer.example",
            AllowPrivateNetwork = true,
            AllowLoopbackHttp = true,
        };

        var result = Validator.Validate("provider", options);

        Assert.True(result.Failed);
        Assert.NotNull(result.FailureMessage);
        Assert.Contains("ProviderMetadataSourceOptions.Issuer", result.FailureMessage);
        Assert.Contains("address_refused", result.FailureMessage);
    }

    #endregion
}
