// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Cose.Algorithms;
using NCode.Cose.Keys;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Secrets;

namespace NCode.Cose.Tests;

public class DefaultRegistrationTests
{
    #region AddCoseLibrary Tests

    [Fact]
    public async Task AddCoseLibrary_Registered_ResolvesEveryService()
    {
        await using var host = new CoseTestHost();

        Assert.NotNull(host.Serializer);
        Assert.NotNull(host.KeyConverter);
        Assert.NotNull(host.Algorithms);
        Assert.NotNull(host.Services.GetRequiredService<ICoseKeyTypeCatalog>());
        Assert.NotNull(host.Services.GetRequiredService<IOptions<CoseOptions>>().Value);
    }

    [Fact]
    public async Task AddCoseLibrary_DefaultAlgorithms_ExcludeTheOptInDescriptors()
    {
        await using var host = new CoseTestHost();

        Assert.False(host.Algorithms.TryGet(CoseAlgorithmIdentifiers.HmacSha256Truncated64, out _));
        Assert.False(host.Algorithms.TryGet(CoseAlgorithmIdentifiers.RsaesOaepSha1, out _));
        Assert.False(host.Algorithms.TryGet(CoseAlgorithmIdentifiers.Rs256, out _));
        Assert.True(host.Algorithms.TryGet(CoseAlgorithmIdentifiers.Ed25519, out _));
    }

    [Theory]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsA128Kw, false)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsA192Kw, false)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsA256Kw, false)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsA128Kw, true)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsA192Kw, true)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsA256Kw, true)]
    public async Task AddCoseLibrary_EcdhKeyWrapDescriptor_BindsTheEcdhAlgorithmWithItsKeyWrap(
        int identifier,
        bool isStatic
    )
    {
        await using var host = new CoseTestHost();

        Assert.True(host.Algorithms.TryGet(identifier, out var binding));
        var algorithm = Assert.IsType<CoseEcdhAlgorithm>(binding.JoseAlgorithm);
        Assert.True(algorithm.SupportsKeyWrapping);
        Assert.Equal(isStatic, algorithm.IsStatic);
    }

    [Fact]
    public async Task AddCoseLibrary_Registered_RegistersTheEcdhHkdfAlgorithms()
    {
        await using var host = new CoseTestHost();

        var hkdfs = host.Services.GetServices<CoseEcdhHkdf>().ToList();
        var names = hkdfs.Select(hkdf => hkdf.Name);
        var staticNames = hkdfs.Where(hkdf => hkdf.IsStatic).Select(hkdf => hkdf.Name);

        Assert.Equal(
            [
                "ECDH-SS+HKDF-256",
                "ECDH-SS+HKDF-512",
                "ECDH-SS+HKDF-256+A128KW",
                "ECDH-SS+HKDF-256+A192KW",
                "ECDH-SS+HKDF-256+A256KW",
            ],
            staticNames
        );
        Assert.Equal(
            [
                "ECDH-ES+HKDF-256",
                "ECDH-ES+HKDF-512",
                "ECDH-SS+HKDF-256",
                "ECDH-SS+HKDF-512",
                "ECDH-ES+HKDF-256+A128KW",
                "ECDH-ES+HKDF-256+A192KW",
                "ECDH-ES+HKDF-256+A256KW",
                "ECDH-SS+HKDF-256+A128KW",
                "ECDH-SS+HKDF-256+A192KW",
                "ECDH-SS+HKDF-256+A256KW",
            ],
            names
        );
    }

    [Theory]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhEsHkdf256,
        AlgorithmNames.KeyManagement.EcdhEsHkdf256,
        "ECDH-ES+HKDF-256"
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhEsHkdf512,
        AlgorithmNames.KeyManagement.EcdhEsHkdf512,
        "ECDH-ES+HKDF-512"
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhSsHkdf256,
        AlgorithmNames.KeyManagement.EcdhSsHkdf256,
        "ECDH-SS+HKDF-256"
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhSsHkdf512,
        AlgorithmNames.KeyManagement.EcdhSsHkdf512,
        "ECDH-SS+HKDF-512"
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhEsA128Kw,
        AlgorithmNames.KeyManagement.EcdhEsHkdf256Aes128,
        "ECDH-ES+HKDF-256+A128KW"
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhEsA192Kw,
        AlgorithmNames.KeyManagement.EcdhEsHkdf256Aes192,
        "ECDH-ES+HKDF-256+A192KW"
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhEsA256Kw,
        AlgorithmNames.KeyManagement.EcdhEsHkdf256Aes256,
        "ECDH-ES+HKDF-256+A256KW"
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhSsA128Kw,
        AlgorithmNames.KeyManagement.EcdhSsHkdf256Aes128,
        "ECDH-SS+HKDF-256+A128KW"
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhSsA192Kw,
        AlgorithmNames.KeyManagement.EcdhSsHkdf256Aes192,
        "ECDH-SS+HKDF-256+A192KW"
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhSsA256Kw,
        AlgorithmNames.KeyManagement.EcdhSsHkdf256Aes256,
        "ECDH-SS+HKDF-256+A256KW"
    )]
    public async Task AddCoseLibrary_EcdhAlgorithm_IsTheJoseAlgorithmItsConstantNames(
        int identifier,
        string constant,
        string expectedName
    )
    {
        await using var host = new CoseTestHost();

        Assert.Equal(expectedName, constant);
        Assert.True(host.Algorithms.TryGet(identifier, out var binding));
        Assert.Equal(constant, binding.Algorithm.JoseAlgorithmName);
        Assert.Equal(constant, binding.JoseAlgorithm.Name);
    }

    [Fact]
    public async Task AddCoseLibrary_InvalidOptions_FailsValidation()
    {
        await using var host = new CoseTestHost(options => options.MaxRecipients = 0);

        Assert.Throws<OptionsValidationException>(() =>
            host.Services.GetRequiredService<IOptions<CoseOptions>>().Value
        );
    }

    #endregion

    #region AddCoseAlgorithm Tests

    [Fact]
    public async Task AddCoseAlgorithm_DefaultDescriptor_IsRegisteredOnce()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        var cose = serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddCoseLibrary();
        cose.AddCoseAlgorithm(CoseAlgorithms.Es256);
        await using var provider = serviceCollection.BuildServiceProvider();

        var descriptors = provider.GetServices<CoseAlgorithm>().ToList();

        Assert.Equal(descriptors.Count, descriptors.Distinct().Count());
        Assert.Single(descriptors, CoseAlgorithms.Es256);
        Assert.Single(provider.GetServices<ICoseSerializer>());
    }

    [Fact]
    public async Task AddCoseAlgorithm_TruncatedHmac_MakesItAvailable()
    {
        await using var host = new CoseTestHost(
            extraAlgorithms: [CoseAlgorithms.HmacSha256Truncated64]
        );

        Assert.True(host.Algorithms.TryGet(CoseAlgorithmIdentifiers.HmacSha256Truncated64, out _));
    }

    [Fact]
    public void AddCoseAlgorithm_NullAlgorithm_Throws()
    {
        var serviceCollection = new ServiceCollection();
        var cose = serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddCoseLibrary();

        Assert.Throws<ArgumentNullException>(() => cose.AddCoseAlgorithm(null!));
    }

    #endregion
}
