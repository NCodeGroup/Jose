// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose.DPoP;
using NCode.Jose.Replay;
using NCode.Secrets;

namespace NCode.Jose.Tests;

public class DefaultRegistrationTests
{
    private static ServiceProvider BuildProvider(Action<IServiceCollection> configure)
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        configure(serviceCollection);
        return serviceCollection.BuildServiceProvider();
    }

    #region AddJoseLibrary Tests

    [Fact]
    public async Task AddJoseLibrary_WhenCallbackGiven_AppliesItToTheSerializerOptions()
    {
        await using var provider = BuildProvider(services =>
            services.AddSecretsLibrary().AddJoseLibrary(options => options.MaxRecipients = 4)
        );

        var options = provider.GetRequiredService<IOptions<JoseSerializerOptions>>().Value;

        Assert.Equal(4, options.MaxRecipients);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenCalledWithoutCallback_KeepsTheDefaults()
    {
        await using var provider = BuildProvider(services =>
            services.AddSecretsLibrary().AddJoseLibrary()
        );

        var options = provider.GetRequiredService<IOptions<JoseSerializerOptions>>().Value;

        Assert.Equal(16, options.MaxRecipients);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenCallbackIsInvalid_FailsAtStartup()
    {
        await using var provider = BuildProvider(services =>
            services.AddSecretsLibrary().AddJoseLibrary(options => options.MaxRecipients = 0)
        );

        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        Assert.Throws<OptionsValidationException>(startupValidator.Validate);
    }

    [Fact]
    public void AddJoseLibrary_WhenCallbackIsNull_Throws()
    {
        var builder = new ServiceCollection().AddSecretsLibrary();

        Assert.Throws<ArgumentNullException>(() => builder.AddJoseLibrary(configureOptions: null!));
    }

    #endregion

    #region ConfigureReplayCache Tests

    [Fact]
    public async Task ConfigureReplayCache_WhenCalled_AppliesTheCallback()
    {
        await using var provider = BuildProvider(services =>
        {
            var jose = services.AddSecretsLibrary().AddJoseLibrary();
            var chained = jose.ConfigureReplayCache(options => options.MaxEntries = 50);
            Assert.Same(jose, chained);
        });

        var options = provider.GetRequiredService<IOptions<MemoryReplayCacheOptions>>().Value;

        Assert.Equal(50, options.MaxEntries);
    }

    [Fact]
    public void ConfigureReplayCache_WhenCallbackIsNull_Throws()
    {
        var jose = new ServiceCollection().AddSecretsLibrary().AddJoseLibrary();

        Assert.Throws<ArgumentNullException>(() => jose.ConfigureReplayCache(null!));
    }

    #endregion

    #region ConfigureDPoPNonces Tests

    [Fact]
    public async Task ConfigureDPoPNonces_WhenCalled_AppliesTheCallback()
    {
        await using var provider = BuildProvider(services =>
        {
            var jose = services.AddSecretsLibrary().AddJoseLibrary();
            var chained = jose.ConfigureDPoPNonces(options =>
                options.RotationPeriod = TimeSpan.FromMinutes(1)
            );
            Assert.Same(jose, chained);
        });

        var options = provider.GetRequiredService<IOptions<DPoPNonceOptions>>().Value;

        Assert.Equal(TimeSpan.FromMinutes(1), options.RotationPeriod);
    }

    [Fact]
    public void ConfigureDPoPNonces_WhenCallbackIsNull_Throws()
    {
        var jose = new ServiceCollection().AddSecretsLibrary().AddJoseLibrary();

        Assert.Throws<ArgumentNullException>(() => jose.ConfigureDPoPNonces(null!));
    }

    #endregion
}
