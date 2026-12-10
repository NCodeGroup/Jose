// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose.EdDsa.Keys;
using NCode.Jose.EdDsa.KeyTypes;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Secrets;
using Xunit;

namespace NCode.Jose.EdDsa.Tests;

// See ADR-1592.
public sealed class OkpJsonWebKeyProjectionRegistrationTests
{
    #region AddEdDsa Tests

    [Fact]
    public async Task AddEdDsa_RegistersTheOkpProjection_AndTheHostStarts()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddEdDsa();

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();

        Assert.True(catalog.TryGet(OkpSecretKey.TypeName, out var projection));
        Assert.IsType<OkpJsonWebKeyProjection>(projection);

        var startupValidator = provider.GetRequiredService<IStartupValidator>();
        var exception = Record.Exception(startupValidator.Validate);
        Assert.Null(exception);
    }

    #endregion
}
