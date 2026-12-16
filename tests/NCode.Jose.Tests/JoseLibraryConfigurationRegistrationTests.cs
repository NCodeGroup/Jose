// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose.DPoP;
using NCode.Jose.Replay;
using NCode.Registration;
using NCode.Secrets;

namespace NCode.Jose.Tests;

public class JoseLibraryConfigurationRegistrationTests
{
    private static IServiceBuilder<JoseLibrary> CreateBuilder(
        ServiceCollection serviceCollection
    ) => serviceCollection.AddSecretsLibrary().AddJoseLibrary();

    private static ServiceProvider BuildProvider(ServiceCollection serviceCollection)
    {
        serviceCollection.AddLogging();
        var providerOptions = new ServiceProviderOptions
        {
            ValidateOnBuild = true,
            ValidateScopes = true,
        };
        return serviceCollection.BuildServiceProvider(providerOptions);
    }

    #region ConfigureReplayCache Tests

    [Fact]
    public async Task ConfigureReplayCache_WhenCalled_AppliesTheCallback()
    {
        var serviceCollection = new ServiceCollection();
        CreateBuilder(serviceCollection).ConfigureReplayCache(options => options.MaxEntries = 50);
        await using var provider = BuildProvider(serviceCollection);

        var options = provider.GetRequiredService<IOptions<MemoryReplayCacheOptions>>().Value;

        Assert.Equal(50, options.MaxEntries);
    }

    [Fact]
    public void ConfigureReplayCache_WhenCalled_ReturnsTheSameBuilder()
    {
        var builder = CreateBuilder(new ServiceCollection());

        var chained = builder.ConfigureReplayCache(static _ => { });

        Assert.Same(builder, chained);
    }

    [Fact]
    public async Task ConfigureReplayCache_WhenValueIsInvalid_FailsAtStartupNamingTheProperty()
    {
        var serviceCollection = new ServiceCollection();
        CreateBuilder(serviceCollection).ConfigureReplayCache(options => options.MaxEntries = 0);
        await using var provider = BuildProvider(serviceCollection);

        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);
        Assert.Contains("MaxEntries", exception.Message);
    }

    [Fact]
    public void ConfigureReplayCache_WhenCallbackIsNull_Throws()
    {
        var builder = CreateBuilder(new ServiceCollection());

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.ConfigureReplayCache(null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public void ConfigureReplayCache_WhenBuilderIsNull_Throws()
    {
        IServiceBuilder<JoseLibrary> builder = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.ConfigureReplayCache(static _ => { })
        );

        Assert.Equal("builder", exception.ParamName);
    }

    #endregion

    #region ConfigureDPoPNonces Tests

    [Fact]
    public async Task ConfigureDPoPNonces_WhenCalled_AppliesTheCallback()
    {
        var serviceCollection = new ServiceCollection();
        CreateBuilder(serviceCollection)
            .ConfigureDPoPNonces(options => options.RotationPeriod = TimeSpan.FromMinutes(1));
        await using var provider = BuildProvider(serviceCollection);

        var options = provider.GetRequiredService<IOptions<DPoPNonceOptions>>().Value;

        Assert.Equal(TimeSpan.FromMinutes(1), options.RotationPeriod);
    }

    [Fact]
    public void ConfigureDPoPNonces_WhenCalled_ReturnsTheSameBuilder()
    {
        var builder = CreateBuilder(new ServiceCollection());

        var chained = builder.ConfigureDPoPNonces(static _ => { });

        Assert.Same(builder, chained);
    }

    [Fact]
    public async Task ConfigureDPoPNonces_WhenValueIsInvalid_FailsAtStartupNamingTheProperty()
    {
        var serviceCollection = new ServiceCollection();
        CreateBuilder(serviceCollection)
            .ConfigureDPoPNonces(options => options.RotationPeriod = TimeSpan.Zero);
        await using var provider = BuildProvider(serviceCollection);

        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);
        Assert.Contains("RotationPeriod", exception.Message);
    }

    [Fact]
    public void ConfigureDPoPNonces_WhenCallbackIsNull_Throws()
    {
        var builder = CreateBuilder(new ServiceCollection());

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.ConfigureDPoPNonces(null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public void ConfigureDPoPNonces_WhenBuilderIsNull_Throws()
    {
        IServiceBuilder<JoseLibrary> builder = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.ConfigureDPoPNonces(static _ => { })
        );

        Assert.Equal("builder", exception.ParamName);
    }

    #endregion
}
