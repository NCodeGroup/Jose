// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Registration;
using NCode.Secrets;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Provides tests for <see cref="ProviderMetadataSourceResolverRegistration"/> through the real composition.
/// </summary>
public class ProviderMetadataSourceResolverRegistrationTests
{
    #region AddProviderMetadataSourceResolver Tests

    [Fact]
    public void AddProviderMetadataSourceResolver_WhenTheBuilderIsNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            ((IServiceBuilder<DiscoveryLibrary>)null!).AddProviderMetadataSourceResolver(static _ =>
            { })
        );

        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddProviderMetadataSourceResolver_WhenTheCallbackIsNull_ThrowsArgumentNullException()
    {
        var serviceCollection = new ServiceCollection();
        var builder = serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddDiscoveryLibrary();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddProviderMetadataSourceResolver(null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public async Task AddProviderMetadataSourceResolver_WhenResolved_ReturnsOneInstance()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection
            .AddSecretsLibrary()
            .AddJoseLibrary()
            .AddDiscoveryLibrary()
            .AddProviderMetadataSourceResolver();
        await using var services = serviceCollection.BuildServiceProvider();

        var first = services.GetRequiredService<IProviderMetadataSourceResolver>();
        var second = services.GetRequiredService<IProviderMetadataSourceResolver>();
        var options = services.GetRequiredService<
            IOptions<ProviderMetadataSourceResolverOptions>
        >();

        Assert.Same(first, second);
        Assert.Equal(1024, options.Value.MaxSources);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public async Task AddProviderMetadataSourceResolver_WhenMaxSourcesIsBelowOne_FailsWhenTheHostStarts(
        int maxSources
    )
    {
        await using var host = new DiscoveryTestHost(configureResolver: options =>
            options.MaxSources = maxSources
        );

        var exception = Assert.Throws<OptionsValidationException>(() =>
            host.StartupValidator.Validate()
        );

        Assert.Contains("ProviderMetadataSourceResolverOptions.MaxSources", exception.Message);
        Assert.Contains($"it is {maxSources}", exception.Message);
    }

    [Fact]
    public async Task AddProviderMetadataSourceResolver_WhenMaxSourcesIsOne_TheHostStarts()
    {
        await using var host = new DiscoveryTestHost(configureResolver: static options =>
            options.MaxSources = 1
        );

        host.StartupValidator.Validate();
    }

    #endregion
}
