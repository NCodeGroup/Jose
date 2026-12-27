// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Registration;
using NCode.Secrets;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Provides tests for <see cref="ProviderMetadataSourceRegistration"/> through the real composition.
/// </summary>
public class ProviderMetadataSourceRegistrationTests
{
    private static IServiceBuilder<DiscoveryLibrary> CreateBuilder()
    {
        var serviceCollection = new ServiceCollection();
        var jose = serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        return jose.AddDiscoveryLibrary();
    }

    #region AddProviderMetadataSource Tests

    [Fact]
    public void AddProviderMetadataSource_WhenTheBuilderIsNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            ((IServiceBuilder<DiscoveryLibrary>)null!).AddProviderMetadataSource(
                DiscoveryTestHost.MetadataSourceName,
                static _ => { }
            )
        );

        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddProviderMetadataSource_WhenTheNameIsEmpty_ThrowsArgumentException()
    {
        var builder = CreateBuilder();

        var exception = Assert.Throws<ArgumentException>(() =>
            builder.AddProviderMetadataSource(string.Empty, static _ => { })
        );

        Assert.Equal("name", exception.ParamName);
    }

    [Fact]
    public void AddProviderMetadataSource_WhenTheCallbackIsNull_ThrowsArgumentNullException()
    {
        var builder = CreateBuilder();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddProviderMetadataSource(DiscoveryTestHost.MetadataSourceName, null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public async Task AddProviderMetadataSource_WhenResolvedByName_ReturnsOneInstanceOfTheIssuer()
    {
        await using var host = new DiscoveryTestHost(configureMetadataSource: static options =>
            options.Issuer = DiscoveryTestHost.Issuer
        );

        var first = host.MetadataSource;
        var second = host.MetadataSource;
        var other = host.Services.GetKeyedService<IProviderMetadataSource>("other");

        Assert.Same(first, second);
        Assert.Equal(DiscoveryTestHost.Issuer, first.Issuer);
        Assert.Null(other);
    }

    [Theory]
    [InlineData("http://issuer.example")]
    [InlineData("https://issuer.example/?tenant=1")]
    public async Task AddProviderMetadataSource_WhenTheIssuerIsRefused_TheStartFails(string issuer)
    {
        await using var host = new DiscoveryTestHost(configureMetadataSource: options =>
            options.Issuer = issuer
        );

        var exception = Assert.Throws<OptionsValidationException>(host.StartupValidator.Validate);

        Assert.Contains(DiscoveryFailureCodes.AddressRefused, exception.Message);
    }

    [Fact]
    public async Task AddProviderMetadataSource_WhenTheProviderServesItsMetadataAndKeys_ResolvesTheKeys()
    {
        await using var host = new DiscoveryTestHost(configureMetadataSource: static options =>
            options.Issuer = DiscoveryTestHost.Issuer
        );
        host.Stub.Enqueue(
            StubHttpMessageHandler.Json(
                """{"issuer":"https://issuer.example","jwks_uri":"https://keys.example/jwks"}""",
                "application/json"
            )
        );
        var key = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        host.Stub.Enqueue(
            StubHttpMessageHandler.Json(DiscoveryTestKeys.CreateKeySet(host.Services, [key]))
        );

        var keys = await host.MetadataSource.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(secretKey => secretKey.KeyId));
        Assert.Equal(2, host.Stub.Requests.Count);
    }

    [Fact]
    public async Task AddProviderMetadataSource_WhenTheIssuerIsOnLoopbackAndNotAllowed_ThrowsAddressRefused()
    {
        await using var host = new DiscoveryTestHost(
            useStub: false,
            configureMetadataSource: static options => options.Issuer = "https://127.0.0.1"
        );

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.MetadataSource.GetMetadataAsync(CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
    }

    [Fact]
    public async Task AddProviderMetadataSource_WhenLoopbackHttpIsAllowedWithoutThePrivateNetwork_TheStartFails()
    {
        await using var host = new DiscoveryTestHost(configureMetadataSource: static options =>
        {
            options.Issuer = "http://localhost:5000";
            options.AllowLoopbackHttp = true;
        });

        var exception = Assert.Throws<OptionsValidationException>(host.StartupValidator.Validate);

        Assert.Contains("ProviderMetadataSourceOptions.AllowLoopbackHttp", exception.Message);
        Assert.Contains("AllowPrivateNetwork", exception.Message);
    }

    [Fact]
    public async Task AddProviderMetadataSource_WhenLoopbackHttpIsAllowedWithThePrivateNetwork_TheHostStarts()
    {
        await using var host = new DiscoveryTestHost(configureMetadataSource: static options =>
        {
            options.Issuer = "http://localhost:5000";
            options.AllowPrivateNetwork = true;
            options.AllowLoopbackHttp = true;
        });

        host.StartupValidator.Validate();
    }

    #endregion
}
