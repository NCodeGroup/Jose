// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Providers;

namespace NCode.Jose.Discovery.Tests.Providers;

/// <summary>
/// Provides unit tests for the <see cref="DefaultProviderMetadataSourceResolver"/> class through the real composition.
/// </summary>
public class DefaultProviderMetadataSourceResolverTests
{
    private const string OtherIssuer = "https://other.example";

    #region GetSource Tests

    [Fact]
    public async Task GetSource_WhenCalledTwiceForOneIssuerAndKind_ReturnsTheSameSource()
    {
        await using var host = new DiscoveryTestHost(configureResolver: static _ => { });

        var first = host.Resolver.GetSource(
            DiscoveryTestHost.Issuer,
            ProviderMetadataKinds.OpenIdConfiguration
        );
        var second = host.Resolver.GetSource(
            DiscoveryTestHost.Issuer,
            ProviderMetadataKinds.OpenIdConfiguration
        );
        var otherKind = host.Resolver.GetSource(
            DiscoveryTestHost.Issuer,
            ProviderMetadataKinds.OAuthAuthorizationServer
        );

        Assert.Same(first, second);
        Assert.NotSame(first, otherKind);
        Assert.Equal(DiscoveryTestHost.Issuer, first.Issuer);
    }

    [Fact]
    public async Task GetSource_WhenTheSourceIsAsked_FetchesTheMetadataAndTheKeysOfItsJwksUri()
    {
        await using var host = new DiscoveryTestHost(configureResolver: static _ => { });
        var key = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        host.Stub.Enqueue(
            StubHttpMessageHandler.Json(
                """{"issuer":"https://issuer.example","jwks_uri":"https://issuer.example/jwks"}""",
                "application/json"
            )
        );
        host.Stub.Enqueue(
            StubHttpMessageHandler.Json(DiscoveryTestKeys.CreateKeySet(host.Services, key))
        );
        var source = host.Resolver.GetSource(
            DiscoveryTestHost.Issuer,
            ProviderMetadataKinds.OpenIdConfiguration
        );

        var metadata = await source.GetMetadataAsync(CancellationToken.None);
        var keys = await source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal("https://issuer.example/jwks", metadata.JwksUri?.OriginalString);
        Assert.Equal(["key-1"], keys.Select(found => found.KeyId));
        Assert.Equal(
            "https://issuer.example/.well-known/openid-configuration",
            host.Stub.Requests[0].RequestUri?.OriginalString
        );
    }

    [Theory]
    [InlineData("http://issuer.example")]
    [InlineData("https://issuer.example/?tenant=1")]
    [InlineData("https://user@issuer.example")]
    [InlineData("https://issuer.example/#tenant")]
    public async Task GetSource_WhenTheIssuerIsRefused_ThrowsAddressRefusedWithoutTheIssuer(
        string issuer
    )
    {
        await using var host = new DiscoveryTestHost(configureResolver: static _ => { });

        var exception = Assert.Throws<DiscoveryException>(() =>
            host.Resolver.GetSource(issuer, ProviderMetadataKinds.OpenIdConfiguration)
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
        Assert.DoesNotContain(issuer, exception.Message);
        Assert.Empty(host.Stub.Requests);
    }

    [Theory]
    [InlineData("")]
    [InlineData("a/b")]
    [InlineData("..")]
    public async Task GetSource_WhenTheKindIsNotOnePathSegment_ThrowsArgumentException(string kind)
    {
        await using var host = new DiscoveryTestHost(configureResolver: static _ => { });

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Resolver.GetSource(DiscoveryTestHost.Issuer, kind)
        );

        Assert.Equal("kind", exception.ParamName);
    }

    [Fact]
    public async Task GetSource_WhenTheIssuerIsNull_ThrowsArgumentNullException()
    {
        await using var host = new DiscoveryTestHost(configureResolver: static _ => { });

        var exception = Assert.Throws<ArgumentNullException>(() =>
            host.Resolver.GetSource(null!, ProviderMetadataKinds.OpenIdConfiguration)
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public async Task GetSource_WhenTheKindIsNull_ThrowsArgumentNullException()
    {
        await using var host = new DiscoveryTestHost(configureResolver: static _ => { });

        var exception = Assert.Throws<ArgumentNullException>(() =>
            host.Resolver.GetSource(DiscoveryTestHost.Issuer, null!)
        );

        Assert.Equal("kind", exception.ParamName);
    }

    [Fact]
    public async Task GetSource_WhenTheIssuerIsAtTheLengthLimit_ReturnsItsSource()
    {
        await using var host = new DiscoveryTestHost(configureResolver: static _ => { });
        var issuer = CreateIssuer(DefaultProviderMetadataSourceResolver.MaxIssuerLength);

        var source = host.Resolver.GetSource(issuer, ProviderMetadataKinds.OpenIdConfiguration);

        Assert.Equal(2048, issuer.Length);
        Assert.Equal(issuer, source.Issuer);
    }

    [Fact]
    public async Task GetSource_WhenTheIssuerIsPastTheLengthLimit_ThrowsAddressRefusedWithoutTheIssuer()
    {
        await using var host = new DiscoveryTestHost(configureResolver: static _ => { });
        var issuer = CreateIssuer(DefaultProviderMetadataSourceResolver.MaxIssuerLength + 1);

        var exception = Assert.Throws<DiscoveryException>(() =>
            host.Resolver.GetSource(issuer, ProviderMetadataKinds.OpenIdConfiguration)
        );

        Assert.Equal(2049, issuer.Length);
        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
        Assert.DoesNotContain(issuer, exception.Message);
        Assert.Contains("2048", exception.Message);
    }

    /// <summary>
    /// Creates an absolute <c>https</c> issuer of a length, its path padded with <c>a</c>.
    /// </summary>
    /// <param name="length">The length of the issuer, in characters.</param>
    /// <returns>The issuer.</returns>
    private static string CreateIssuer(int length)
    {
        const string prefix = "https://issuer.example/";
        return prefix + new string('a', length - prefix.Length);
    }

    [Fact]
    public async Task GetSource_WhenTheLimitIsReached_DropsASourceThatHoldsNoCopy()
    {
        await using var host = new DiscoveryTestHost(configureResolver: static options =>
            options.MaxSources = 1
        );

        var first = host.Resolver.GetSource(
            DiscoveryTestHost.Issuer,
            ProviderMetadataKinds.OpenIdConfiguration
        );
        var other = host.Resolver.GetSource(OtherIssuer, ProviderMetadataKinds.OpenIdConfiguration);
        var again = host.Resolver.GetSource(
            DiscoveryTestHost.Issuer,
            ProviderMetadataKinds.OpenIdConfiguration
        );

        Assert.NotSame(first, other);
        Assert.NotSame(first, again);
        Assert.Equal(DiscoveryTestHost.Issuer, again.Issuer);
    }

    #endregion
}
