// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Providers;

namespace NCode.Jose.Discovery.Tests.Providers;

/// <summary>
/// Provides unit tests for the <see cref="ProviderMetadataAddress"/> class.
/// </summary>
public class ProviderMetadataAddressTests
{
    #region IsIssuer Tests

    [Theory]
    [InlineData("https://issuer.example")]
    [InlineData("https://issuer.example/")]
    [InlineData("https://issuer.example:8443/tenant/v2.0")]
    public void IsIssuer_WhenTheIssuerIsAbsoluteHttps_ReturnsTrue(string issuer)
    {
        var result = ProviderMetadataAddress.IsIssuer(issuer);

        Assert.True(result);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("http://issuer.example")]
    [InlineData("https://issuer.example/?tenant=1")]
    [InlineData("https://issuer.example/#tenant")]
    [InlineData("https://user@issuer.example")]
    [InlineData("issuer.example")]
    public void IsIssuer_WhenTheIssuerIsRefused_ReturnsFalse(string? issuer)
    {
        var result = ProviderMetadataAddress.IsIssuer(issuer);

        Assert.False(result);
    }

    [Theory]
    [InlineData("http://localhost:5000")]
    [InlineData("http://127.0.0.1:5000/tenant")]
    public void IsIssuer_WhenLoopbackHttpIsAllowedAndTheHostIsLoopback_ReturnsTrue(string issuer)
    {
        Assert.True(ProviderMetadataAddress.IsIssuer(issuer, allowLoopbackHttp: true));
        Assert.False(ProviderMetadataAddress.IsIssuer(issuer, allowLoopbackHttp: false));
    }

    [Theory]
    [InlineData("http://issuer.example")]
    [InlineData("http://localhost:5000/?tenant=1")]
    public void IsIssuer_WhenLoopbackHttpIsAllowedAndTheIssuerIsNotLoopbackHttp_ReturnsFalse(
        string issuer
    )
    {
        Assert.False(ProviderMetadataAddress.IsIssuer(issuer, allowLoopbackHttp: true));
    }

    #endregion

    #region IsKind Tests

    [Theory]
    [InlineData("openid-configuration")]
    [InlineData("oauth-authorization-server")]
    [InlineData("custom_kind.v1")]
    public void IsKind_WhenTheKindIsOnePathSegment_ReturnsTrue(string kind)
    {
        var result = ProviderMetadataAddress.IsKind(kind);

        Assert.True(result);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("a/b")]
    [InlineData("a b")]
    [InlineData("a?b")]
    [InlineData("é")]
    public void IsKind_WhenTheKindIsNotOnePathSegment_ReturnsFalse(string? kind)
    {
        var result = ProviderMetadataAddress.IsKind(kind);

        Assert.False(result);
    }

    #endregion

    #region Build Tests

    [Theory]
    [InlineData(
        "http://localhost:5000",
        "http://localhost:5000/.well-known/oauth-authorization-server"
    )]
    [InlineData(
        "http://127.0.0.1:5000/tenant/",
        "http://127.0.0.1:5000/.well-known/oauth-authorization-server/tenant"
    )]
    public void Build_WhenTheIssuerIsHttpAndTheKindIsInserted_InsertsItAfterTheAuthority(
        string issuer,
        string expected
    )
    {
        var result = ProviderMetadataAddress.Build(
            issuer,
            ProviderMetadataKinds.OAuthAuthorizationServer
        );

        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData(
        "https://issuer.example",
        "https://issuer.example/.well-known/openid-configuration"
    )]
    [InlineData(
        "https://issuer.example/",
        "https://issuer.example/.well-known/openid-configuration"
    )]
    [InlineData(
        "https://issuer.example/tenant",
        "https://issuer.example/tenant/.well-known/openid-configuration"
    )]
    [InlineData(
        "https://issuer.example/tenant/",
        "https://issuer.example/tenant/.well-known/openid-configuration"
    )]
    public void Build_WhenTheKindIsOpenIdConfiguration_AppendsTheSuffix(
        string issuer,
        string expected
    )
    {
        var result = ProviderMetadataAddress.Build(
            issuer,
            ProviderMetadataKinds.OpenIdConfiguration
        );

        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData(
        "https://issuer.example",
        "https://issuer.example/.well-known/oauth-authorization-server"
    )]
    [InlineData(
        "https://issuer.example/",
        "https://issuer.example/.well-known/oauth-authorization-server"
    )]
    [InlineData(
        "https://issuer.example/tenant",
        "https://issuer.example/.well-known/oauth-authorization-server/tenant"
    )]
    [InlineData(
        "https://issuer.example:8443/a/b/",
        "https://issuer.example:8443/.well-known/oauth-authorization-server/a/b"
    )]
    public void Build_WhenTheKindIsAnotherSuffix_InsertsItBetweenTheHostAndThePath(
        string issuer,
        string expected
    )
    {
        var result = ProviderMetadataAddress.Build(
            issuer,
            ProviderMetadataKinds.OAuthAuthorizationServer
        );

        Assert.Equal(expected, result);
    }

    #endregion
}
