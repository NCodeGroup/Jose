// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose.EdDsa.Keys;
using NCode.Jose.EdDsa.KeyTypes;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Secrets;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.KeyTypes;

// See ADR-1592.
public sealed class OkpJsonWebKeyProjectionRegistrationTests
{
    private static ServiceCollection CreateServiceCollection()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddEdDsa();
        return serviceCollection;
    }

    #region AddEdDsa Tests

    [Fact]
    public async Task AddEdDsa_WhenAddedToTheJoseLibrary_RegistersTheOkpProjection()
    {
        var serviceCollection = CreateServiceCollection();

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();

        Assert.True(catalog.TryGet(OkpSecretKey.TypeName, out var projection));
        Assert.IsType<OkpJsonWebKeyProjection>(projection);
    }

    [Fact]
    public async Task AddEdDsa_WhenAddedToTheJoseLibrary_StartsTheHost()
    {
        var serviceCollection = CreateServiceCollection();

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Record.Exception(startupValidator.Validate);
        Assert.Null(exception);
    }

    #endregion
}
