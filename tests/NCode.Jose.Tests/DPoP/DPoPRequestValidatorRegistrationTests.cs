// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose.DPoP;
using NCode.Secrets;

namespace NCode.Jose.Tests.DPoP;

// See ADR-1627 decisions 2 and 7 and ADR-1631 decisions 3 and 4.
public class DPoPRequestValidatorRegistrationTests : BaseTests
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
    public async Task AddJoseLibrary_WhenCalled_RegistersTheDefaultRequestValidator()
    {
        await using var provider = CreateServiceCollection().BuildServiceProvider();

        var first = provider.GetRequiredService<IDPoPRequestValidator>();
        var second = provider.GetRequiredService<IDPoPRequestValidator>();

        Assert.IsType<DefaultDPoPRequestValidator>(first);
        Assert.Same(first, second);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenTheHostRegistersARequestValidatorFirst_KeepsTheHostsValidator()
    {
        var hostValidator = CreateStrictMock<IDPoPRequestValidator>().Object;
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton(hostValidator);
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        await using var provider = serviceCollection.BuildServiceProvider();

        var validator = provider.GetRequiredService<IDPoPRequestValidator>();

        Assert.Same(hostValidator, validator);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenTheHostRegistersNoNonceService_RegistersTheMemoryNonceService()
    {
        await using var provider = CreateServiceCollection().BuildServiceProvider();

        var first = provider.GetRequiredService<IDPoPNonceService>();
        var second = provider.GetRequiredService<IDPoPNonceService>();

        Assert.IsType<MemoryDPoPNonceService>(first);
        Assert.Same(first, second);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenTheHostRegistersANonceServiceFirst_KeepsTheHostsService()
    {
        var hostService = CreateStrictMock<IDPoPNonceService>().Object;
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton(hostService);
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        await using var provider = serviceCollection.BuildServiceProvider();

        var service = provider.GetRequiredService<IDPoPNonceService>();

        Assert.Same(hostService, service);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenTheHostStartsWithARotationPeriodOfZero_FailsTheHost()
    {
        var serviceCollection = CreateServiceCollection();
        serviceCollection.Configure<DPoPNonceOptions>(options =>
            options.RotationPeriod = TimeSpan.Zero
        );
        await using var serviceProvider = serviceCollection.BuildServiceProvider();
        var startupValidator = serviceProvider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);

        Assert.Contains(nameof(DPoPNonceOptions.RotationPeriod), exception.Message);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenTheHostStartsWithTheDefaultRotationPeriod_StartsTheHost()
    {
        await using var serviceProvider = CreateServiceCollection().BuildServiceProvider();
        var startupValidator = serviceProvider.GetRequiredService<IStartupValidator>();

        var exception = Record.Exception(startupValidator.Validate);

        Assert.Null(exception);
    }

    #endregion
}
