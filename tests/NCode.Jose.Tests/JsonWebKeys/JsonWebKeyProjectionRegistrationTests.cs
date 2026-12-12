// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using NCode.Jose.Algorithms;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Tests.Algorithms.KeyManagement;
using NCode.Jose.Tests.ContributedKeyTypes;
using NCode.Secrets;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Tests.JsonWebKeys;

// See ADR-1592.
public class JsonWebKeyProjectionRegistrationTests : BaseTests
{
    private static ServiceCollection CreateServiceCollection()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        return serviceCollection;
    }

    #region AddJoseLibrary Tests

    [Theory]
    [InlineData(SecretKeyTypes.Rsa, typeof(RsaJsonWebKeyProjection))]
    [InlineData(SecretKeyTypes.Ecc, typeof(EccJsonWebKeyProjection))]
    [InlineData(SecretKeyTypes.Akp, typeof(AkpJsonWebKeyProjection))]
    [InlineData(SecretKeyTypes.Symmetric, typeof(SymmetricJsonWebKeyProjection))]
    public async Task AddJoseLibrary_WhenTheKeyTypeIsBuiltIn_RegistersItsProjection(
        string keyType,
        Type projectionType
    )
    {
        var serviceCollection = CreateServiceCollection();

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();

        Assert.True(catalog.TryGet(keyType, out var projection));
        Assert.IsType(projectionType, projection);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenEveryKeyTypeAnAlgorithmAcceptsHasAProjection_StartsTheHost()
    {
        var serviceCollection = CreateServiceCollection();

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Record.Exception(startupValidator.Validate);
        Assert.Null(exception);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenAKeyTypeAnAlgorithmAcceptsHasNoProjection_FailsTheHost()
    {
        var serviceCollection = CreateServiceCollection();
        var keyTypeDescriptor = ServiceDescriptor.Singleton<
            ISecretKeyTypeDescriptor,
            XkpSecretKeyTypeDescriptor
        >();
        var keyAgreementDescriptor = ServiceDescriptor.Singleton<
            IEcdhKeyAgreement,
            ContributedKeyTypeEcdhTests.XkpEcdhKeyAgreement
        >();
        serviceCollection.TryAddEnumerable(keyTypeDescriptor);
        serviceCollection.TryAddEnumerable(keyAgreementDescriptor);

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);
        Assert.Contains("'xkp'", exception.Message);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenNoAlgorithmAcceptsAKeyTypeWithoutAProjection_StartsTheHost()
    {
        var serviceCollection = CreateServiceCollection();
        var keyTypeDescriptor = ServiceDescriptor.Singleton<
            ISecretKeyTypeDescriptor,
            XkpSecretKeyTypeDescriptor
        >();
        serviceCollection.TryAddEnumerable(keyTypeDescriptor);

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Record.Exception(startupValidator.Validate);
        Assert.Null(exception);
    }

    #endregion
}
