// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Provides tests of the provider metadata and key set sources against a server on a loopback port over plain
/// <c>http</c>, through the real composition and the real primary handler: a source that opts in fetches there, and
/// one that doesn't is refused when the host resolves it, before any request.
/// </summary>
// See ADR-1728.
public class LoopbackHttpTests
{
    private const string JsonMediaType = "application/json";

    private const string JwkSetMediaType = "application/jwk-set+json";

    #region Provider Metadata Source Tests

    [Fact]
    public async Task GetKeysAsync_WhenTheProviderSourceAllowsLoopbackHttp_FetchesTheMetadataAndTheKeysOverHttp()
    {
        await using var server = new LoopbackHttpServer();
        var issuer = server.Origin;
        await using var host = new DiscoveryTestHost(
            useStub: false,
            configureMetadataSource: options =>
            {
                options.Issuer = issuer;
                options.AllowPrivateNetwork = true;
                options.AllowLoopbackHttp = true;
            }
        );
        var key = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        server.Serve(
            "/.well-known/openid-configuration",
            $$"""{"issuer":"{{issuer}}","jwks_uri":"{{issuer}}/jwks"}""",
            JsonMediaType
        );
        server.Serve("/jwks", DiscoveryTestKeys.CreateKeySet(host.Services, key), JwkSetMediaType);

        host.StartupValidator.Validate();
        var metadata = await host.MetadataSource.GetMetadataAsync(CancellationToken.None);
        var keys = await host.MetadataSource.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal($"{issuer}/jwks", metadata.JwksUri?.OriginalString);
        Assert.Equal(["key-1"], keys.Select(found => found.KeyId));
        Assert.Equal(2, server.RequestCount);
    }

    [Fact]
    public async Task MetadataSource_WhenTheProviderSourceDoesNotAllowLoopbackHttp_RefusesItBeforeAnyRequest()
    {
        await using var server = new LoopbackHttpServer();
        var issuer = server.Origin;
        await using var host = new DiscoveryTestHost(
            useStub: false,
            configureMetadataSource: options =>
            {
                options.Issuer = issuer;
                options.AllowPrivateNetwork = true;
            }
        );
        server.Serve(
            "/.well-known/openid-configuration",
            $$"""{"issuer":"{{issuer}}","jwks_uri":"{{issuer}}/jwks"}""",
            JsonMediaType
        );

        // The host refuses the source when it resolves it, before any request.
        var exception = Assert.Throws<OptionsValidationException>(() => host.MetadataSource);

        Assert.Contains("address_refused", exception.Message);
        Assert.Equal(0, server.RequestCount);
    }

    #endregion

    #region Key Set Source Tests

    [Fact]
    public async Task GetKeysAsync_WhenTheKeySetSourceAllowsLoopbackHttp_FetchesTheKeysOverHttp()
    {
        await using var server = new LoopbackHttpServer();
        await using var host = new DiscoveryTestHost(
            address: $"{server.Origin}/jwks",
            allowPrivateNetwork: true,
            useStub: false,
            allowLoopbackHttp: true
        );
        var key = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        server.Serve("/jwks", DiscoveryTestKeys.CreateKeySet(host.Services, key), JwkSetMediaType);

        host.StartupValidator.Validate();
        var keys = await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(found => found.KeyId));
        Assert.Equal(1, server.RequestCount);
    }

    [Fact]
    public async Task Source_WhenTheKeySetSourceDoesNotAllowLoopbackHttp_RefusesItBeforeAnyRequest()
    {
        await using var server = new LoopbackHttpServer();
        await using var host = new DiscoveryTestHost(
            address: $"{server.Origin}/jwks",
            allowPrivateNetwork: true,
            useStub: false
        );
        server.Serve("/jwks", """{"keys":[]}""", JwkSetMediaType);

        // The host refuses the source when it resolves it, before any request.
        var exception = Assert.Throws<OptionsValidationException>(() => host.Source);

        Assert.Contains("address_refused", exception.Message);
        Assert.Equal(0, server.RequestCount);
    }

    #endregion
}
