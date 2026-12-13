// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose.Replay;
using NCode.Secrets;

namespace NCode.Jose.Tests.Replay;

// See ADR-1627 decision 7 and ADR-1628.
public class ReplayCacheRegistrationTests
{
    private static ServiceCollection CreateServiceCollection()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        return serviceCollection;
    }

    #region AddJoseLibrary Tests

    [Fact]
    public async Task AddJoseLibrary_WhenTheHostRegistersNoCache_RegistersTheMemoryReplayCache()
    {
        await using var provider = CreateServiceCollection().BuildServiceProvider();

        var cache = provider.GetRequiredService<IReplayCache>();

        Assert.IsType<MemoryReplayCache>(cache);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenTheCacheIsResolvedInTwoScopes_ResolvesOneInstance()
    {
        await using var provider = CreateServiceCollection().BuildServiceProvider();
        await using var firstScope = provider.CreateAsyncScope();
        await using var secondScope = provider.CreateAsyncScope();

        var first = firstScope.ServiceProvider.GetRequiredService<IReplayCache>();
        var second = secondScope.ServiceProvider.GetRequiredService<IReplayCache>();

        Assert.Same(first, second);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenTheHostRegistersACacheFirst_KeepsTheHostsCache()
    {
        var hostCache = new MemoryReplayCache(
            TimeProvider.System,
            Options.Create(new MemoryReplayCacheOptions())
        );
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton<IReplayCache>(hostCache);
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        await using var provider = serviceCollection.BuildServiceProvider();

        var cache = provider.GetRequiredService<IReplayCache>();

        Assert.Same(hostCache, cache);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenTheHostStartsWithMaxEntriesBelowOne_FailsTheHost()
    {
        var serviceCollection = CreateServiceCollection();
        serviceCollection.Configure<MemoryReplayCacheOptions>(options => options.MaxEntries = 0);
        await using var serviceProvider = serviceCollection.BuildServiceProvider();
        var startupValidator = serviceProvider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);

        Assert.Contains(nameof(MemoryReplayCacheOptions.MaxEntries), exception.Message);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenTheHostStartsWithTheDefaultBound_StartsTheHost()
    {
        await using var serviceProvider = CreateServiceCollection().BuildServiceProvider();
        var startupValidator = serviceProvider.GetRequiredService<IStartupValidator>();

        var exception = Record.Exception(startupValidator.Validate);

        Assert.Null(exception);
    }

    #endregion
}
