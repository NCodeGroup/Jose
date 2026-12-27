// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Registration;
using NCode.Secrets;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Provides tests for <see cref="JsonWebKeySetSourceRegistration"/> through the real composition.
/// </summary>
public class JsonWebKeySetSourceRegistrationTests
{
    private static IServiceBuilder<DiscoveryLibrary> CreateBuilder()
    {
        var serviceCollection = new ServiceCollection();
        var jose = serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        return jose.AddDiscoveryLibrary();
    }

    #region AddJsonWebKeySetSource Tests

    [Fact]
    public void AddJsonWebKeySetSource_WhenTheNameIsEmpty_ThrowsArgumentException()
    {
        var builder = CreateBuilder();

        var exception = Assert.Throws<ArgumentException>(() =>
            builder.AddJsonWebKeySetSource(string.Empty, static _ => { })
        );

        Assert.Equal("name", exception.ParamName);
    }

    [Fact]
    public void AddJsonWebKeySetSource_WhenTheCallbackIsNull_ThrowsArgumentNullException()
    {
        var builder = CreateBuilder();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJsonWebKeySetSource(DiscoveryTestHost.SourceName, null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public async Task AddJsonWebKeySetSource_WhenResolvedByName_ReturnsOneInstance()
    {
        await using var host = new DiscoveryTestHost();

        var first = host.Services.GetRequiredKeyedService<IJsonWebKeySetSource>(
            DiscoveryTestHost.SourceName
        );
        var second = host.Services.GetRequiredKeyedService<IJsonWebKeySetSource>(
            DiscoveryTestHost.SourceName
        );

        Assert.Same(first, second);
    }

    [Fact]
    public async Task AddJsonWebKeySetSource_WhenResolvedByAnotherName_ReturnsNull()
    {
        await using var host = new DiscoveryTestHost();

        var source = host.Services.GetKeyedService<IJsonWebKeySetSource>("other");

        Assert.Null(source);
    }

    [Fact]
    public async Task AddJsonWebKeySetSource_WhenTheAddressIsHttp_TheStartFails()
    {
        await using var host = new DiscoveryTestHost("http://issuer.example/jwks");

        var exception = Assert.Throws<OptionsValidationException>(host.StartupValidator.Validate);

        Assert.Contains(DiscoveryFailureCodes.AddressRefused, exception.Message);
    }

    [Fact]
    public async Task AddJsonWebKeySetSource_WhenLoopbackHttpIsAllowedWithoutThePrivateNetwork_TheStartFails()
    {
        await using var host = new DiscoveryTestHost(
            "http://localhost:5000/jwks",
            allowLoopbackHttp: true
        );

        var exception = Assert.Throws<OptionsValidationException>(host.StartupValidator.Validate);

        Assert.Contains("JsonWebKeySetSourceOptions.AllowLoopbackHttp", exception.Message);
        Assert.Contains("AllowPrivateNetwork", exception.Message);
    }

    [Fact]
    public async Task AddJsonWebKeySetSource_WhenLoopbackHttpIsAllowedWithThePrivateNetwork_TheHostStarts()
    {
        await using var host = new DiscoveryTestHost(
            "http://localhost:5000/jwks",
            allowPrivateNetwork: true,
            allowLoopbackHttp: true
        );

        host.StartupValidator.Validate();
    }

    #endregion
}
