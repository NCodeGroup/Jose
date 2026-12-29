// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Cose.Algorithms;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.EdDsa;
using NCode.Secrets;

namespace NCode.Cose.Tests.Algorithms;

public class DefaultCoseAlgorithmCatalogTests
{
    private static CoseAlgorithm[] Defaults { get; } =
    [
        CoseAlgorithms.Es256,
        CoseAlgorithms.Es384,
        CoseAlgorithms.Es512,
        CoseAlgorithms.Esp256,
        CoseAlgorithms.Esp384,
        CoseAlgorithms.Esp512,
        CoseAlgorithms.Ps256,
        CoseAlgorithms.Ps384,
        CoseAlgorithms.Ps512,
        CoseAlgorithms.HmacSha256,
        CoseAlgorithms.HmacSha384,
        CoseAlgorithms.HmacSha512,
        CoseAlgorithms.A128Gcm,
        CoseAlgorithms.A192Gcm,
        CoseAlgorithms.A256Gcm,
        CoseAlgorithms.Direct,
        CoseAlgorithms.A128Kw,
        CoseAlgorithms.A192Kw,
        CoseAlgorithms.A256Kw,
        CoseAlgorithms.RsaesOaepSha256,
        CoseAlgorithms.RsaesOaepSha512,
    ];

    private static CoseAlgorithm EcdhEsHkdf256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhEsHkdf256,
            Name = "ECDH-ES + HKDF-256",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = "ECDH-ES+HKDF-256",
        };

    private static CoseAlgorithm EcdhEsHkdf512 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhEsHkdf512,
            Name = "ECDH-ES + HKDF-512",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = "ECDH-ES+HKDF-512",
        };

    private static CoseAlgorithm EcdhEsA128Kw { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhEsA128Kw,
            Name = "ECDH-ES + A128KW",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = "ECDH-ES+HKDF-256+A128KW",
        };

    private static CoseEcdhKeyWrap A128KeyWrap { get; } =
        new(CoseAlgorithmIdentifiers.A128Kw, AlgorithmNames.KeyManagement.Aes128, 128);

    private static CoseEcdhHkdf[] EcdhHkdfs { get; } =
    [
        new("ECDH-ES+HKDF-256", HashAlgorithmName.SHA256),
        new("ECDH-ES+HKDF-512", HashAlgorithmName.SHA512),
        new("ECDH-ES+HKDF-256+A128KW", HashAlgorithmName.SHA256, A128KeyWrap),
    ];

    private static ServiceProvider CreateProvider(bool withEdDsa = false)
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        var jose = serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        if (withEdDsa)
            jose.AddEdDsa();

        return serviceCollection.BuildServiceProvider();
    }

    private static DefaultCoseAlgorithmCatalog CreateCatalog(
        IEnumerable<CoseAlgorithm> algorithms,
        IEnumerable<CoseEcdhHkdf>? ecdhHkdfs = null,
        bool withEdDsa = false
    )
    {
        var provider = CreateProvider(withEdDsa);
        return new(
            algorithms,
            provider.GetRequiredService<IAlgorithmCollectionProvider>(),
            ecdhHkdfs ?? EcdhHkdfs,
            provider.GetServices<IEcdhKeyAgreement>()
        );
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_DefaultSetWithoutExtensions_BindsEveryAvailableAlgorithm()
    {
        var catalog = CreateCatalog([
            .. Defaults,
            CoseAlgorithms.EdDsa,
            CoseAlgorithms.Ed25519,
            CoseAlgorithms.Ed448,
            CoseAlgorithms.Es256K,
        ]);

        foreach (var algorithm in Defaults)
            Assert.True(catalog.TryGet(algorithm.Identifier, out _), algorithm.Name);

        Assert.False(catalog.TryGet(CoseAlgorithmIdentifiers.EdDsa, out _));
        Assert.False(catalog.TryGet(CoseAlgorithmIdentifiers.Ed25519, out _));
        Assert.False(catalog.TryGet(CoseAlgorithmIdentifiers.Ed448, out _));
        Assert.False(catalog.TryGet(CoseAlgorithmIdentifiers.Es256K, out _));
        Assert.Equal(Defaults.Length, catalog.Algorithms.Count);
    }

    [Fact]
    public void Constructor_WithEdDsa_BindsTheEdwardsAlgorithms()
    {
        var catalog = CreateCatalog(
            [CoseAlgorithms.EdDsa, CoseAlgorithms.Ed25519, CoseAlgorithms.Ed448],
            withEdDsa: true
        );

        Assert.True(catalog.TryGet(CoseAlgorithmIdentifiers.EdDsa, out var binding));
        Assert.Equal("EdDSA", binding.JoseAlgorithm.Name);
        Assert.True(catalog.TryGet(CoseAlgorithmIdentifiers.Ed25519, out _));
        Assert.True(catalog.TryGet(CoseAlgorithmIdentifiers.Ed448, out _));
    }

    [Fact]
    public void Constructor_EcdhEs_BindsAnHkdfAlgorithmOverTheKeyAgreements()
    {
        var catalog = CreateCatalog([EcdhEsHkdf256, EcdhEsHkdf512], withEdDsa: true);

        Assert.True(catalog.TryGet(CoseAlgorithmIdentifiers.EcdhEsHkdf256, out var binding));
        var algorithm = Assert.IsType<CoseEcdhAlgorithm>(binding.JoseAlgorithm);
        Assert.Equal("ECDH-ES+HKDF-256", algorithm.Name);
        Assert.False(algorithm.SupportsKeyWrapping);
        Assert.Equal(2, algorithm.KeyTypes.Count);
        Assert.True(catalog.TryGet(CoseAlgorithmIdentifiers.EcdhEsHkdf512, out _));
    }

    [Fact]
    public void Constructor_EcdhKeyWrap_BindsAKeyWrapAlgorithmOverTheJoseKeyWrap()
    {
        var catalog = CreateCatalog([EcdhEsA128Kw], withEdDsa: true);

        Assert.True(catalog.TryGet(CoseAlgorithmIdentifiers.EcdhEsA128Kw, out var binding));
        var algorithm = Assert.IsType<CoseEcdhAlgorithm>(binding.JoseAlgorithm);
        Assert.Equal("ECDH-ES+HKDF-256+A128KW", algorithm.Name);
        Assert.True(algorithm.SupportsKeyWrapping);
        Assert.Equal(A128KeyWrap, algorithm.KeyWrap);
        Assert.Equal(2, algorithm.KeyTypes.Count);
    }

    [Fact]
    public void Constructor_EcdhKeyWrapNotRegistered_LeavesTheDescriptorOut()
    {
        var keyWrap = new CoseEcdhKeyWrap(CoseAlgorithmIdentifiers.A128Kw, "A999KW", 128);
        CoseEcdhHkdf[] hkdfs = [new("ECDH-ES+HKDF-256+A128KW", HashAlgorithmName.SHA256, keyWrap)];

        var catalog = CreateCatalog([EcdhEsA128Kw], hkdfs);

        Assert.False(catalog.TryGet(CoseAlgorithmIdentifiers.EcdhEsA128Kw, out _));
    }

    [Fact]
    public void Constructor_EcdhEsWithoutKeyAgreements_LeavesTheDescriptorOut()
    {
        var provider = CreateProvider();
        var catalog = new DefaultCoseAlgorithmCatalog(
            [EcdhEsHkdf256],
            provider.GetRequiredService<IAlgorithmCollectionProvider>(),
            EcdhHkdfs,
            []
        );

        Assert.False(catalog.TryGet(CoseAlgorithmIdentifiers.EcdhEsHkdf256, out _));
    }

    [Fact]
    public void Constructor_MlDsa_BindsExactlyWhenThePlatformSupportsIt()
    {
        var catalog = CreateCatalog([
            CoseAlgorithms.MlDsa44,
            CoseAlgorithms.MlDsa65,
            CoseAlgorithms.MlDsa87,
        ]);

        Assert.Equal(MLDsa.IsSupported ? 3 : 0, catalog.Algorithms.Count);
        Assert.Equal(MLDsa.IsSupported, catalog.TryGet(CoseAlgorithmIdentifiers.MlDsa44, out _));
    }

    [Fact]
    public void Constructor_AesCcmAndChaCha20Poly1305_BindExactlyWhenThePlatformSupportsThem()
    {
        var catalog = CreateCatalog([
            CoseAlgorithms.AesCcm16Tag64Key128,
            CoseAlgorithms.AesCcm64Tag128Key256,
            CoseAlgorithms.ChaCha20Poly1305,
        ]);

        Assert.Equal(
            AesCcm.IsSupported,
            catalog.TryGet(CoseAlgorithmIdentifiers.AesCcm16Tag64Key128, out _)
        );
        Assert.Equal(
            AesCcm.IsSupported,
            catalog.TryGet(CoseAlgorithmIdentifiers.AesCcm64Tag128Key256, out _)
        );
        Assert.Equal(
            ChaCha20Poly1305.IsSupported,
            catalog.TryGet(CoseAlgorithmIdentifiers.ChaCha20Poly1305, out _)
        );
    }

    [Theory]
    [InlineData(CoseAlgorithmKind.Signature, "AES-CCM-16-64-128")]
    [InlineData(CoseAlgorithmKind.Signature, "ChaCha20/Poly1305")]
    [InlineData(CoseAlgorithmKind.KeyDistribution, "AES-CCM-16-64-128")]
    [InlineData(CoseAlgorithmKind.KeyDistribution, "ChaCha20/Poly1305")]
    public void Constructor_NonContentEncryptionBoundToAnAeadName_IsNotBound(
        CoseAlgorithmKind kind,
        string joseAlgorithmName
    )
    {
        var algorithm = new CoseAlgorithm
        {
            Identifier = 1000,
            Name = "bad",
            Kind = kind,
            JoseAlgorithmName = joseAlgorithmName,
        };

        var catalog = CreateCatalog([algorithm]);

        Assert.False(catalog.TryGet(1000, out _));
    }

    [Fact]
    public void Constructor_Es256AndEsp256_BindTheSameJoseAlgorithm()
    {
        var catalog = CreateCatalog([CoseAlgorithms.Es256, CoseAlgorithms.Esp256]);

        Assert.True(catalog.TryGet(CoseAlgorithmIdentifiers.Es256, out var es256));
        Assert.True(catalog.TryGet(CoseAlgorithmIdentifiers.Esp256, out var esp256));
        Assert.Same(es256.JoseAlgorithm, esp256.JoseAlgorithm);
    }

    [Fact]
    public void Constructor_TruncatedHmac_BindsWithTheTagSize()
    {
        var catalog = CreateCatalog([CoseAlgorithms.HmacSha256Truncated64]);

        Assert.True(
            catalog.TryGet(CoseAlgorithmIdentifiers.HmacSha256Truncated64, out var binding)
        );
        Assert.Equal(8, binding.Algorithm.TagSizeBytes);
    }

    [Fact]
    public void Constructor_NullEcdhHkdfs_Throws()
    {
        var provider = CreateProvider();
        var collectionProvider = provider.GetRequiredService<IAlgorithmCollectionProvider>();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new DefaultCoseAlgorithmCatalog([], collectionProvider, null!, [])
        );

        Assert.Equal("ecdhHkdfs", exception.ParamName);
    }

    [Fact]
    public void Constructor_NullKeyAgreements_Throws()
    {
        var provider = CreateProvider();
        var collectionProvider = provider.GetRequiredService<IAlgorithmCollectionProvider>();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new DefaultCoseAlgorithmCatalog([], collectionProvider, [], null!)
        );

        Assert.Equal("keyAgreements", exception.ParamName);
    }

    [Fact]
    public void Constructor_DuplicateEcdhHkdfName_Throws()
    {
        CoseEcdhHkdf[] hkdfs = [EcdhHkdfs[0], EcdhHkdfs[0]];

        var exception = Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog([EcdhEsHkdf256], hkdfs)
        );

        Assert.Contains("ECDH-ES+HKDF-256", exception.Message);
    }

    [Fact]
    public void Constructor_EmptyEcdhHkdfName_Throws()
    {
        CoseEcdhHkdf[] hkdfs = [new(" ", HashAlgorithmName.SHA256)];

        Assert.Throws<InvalidOperationException>(() => CreateCatalog([EcdhEsHkdf256], hkdfs));
    }

    [Fact]
    public void Constructor_NullEcdhHkdf_Throws()
    {
        CoseEcdhHkdf[] hkdfs = [null!];

        Assert.Throws<InvalidOperationException>(() => CreateCatalog([EcdhEsHkdf256], hkdfs));
    }

    [Fact]
    public void Constructor_DuplicateIdentifier_Throws()
    {
        Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog([CoseAlgorithms.Es256, CoseAlgorithms.Es256])
        );
    }

    [Fact]
    public void Constructor_NullDescriptor_Throws()
    {
        Assert.Throws<InvalidOperationException>(() => CreateCatalog([null!]));
    }

    [Fact]
    public void Constructor_EmptyName_Throws()
    {
        var algorithm = new CoseAlgorithm
        {
            Identifier = 1000,
            Name = " ",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EcdsaSha256,
        };

        Assert.Throws<InvalidOperationException>(() => CreateCatalog([algorithm]));
    }

    [Fact]
    public void Constructor_SignatureBoundToHmac_Throws()
    {
        var algorithm = new CoseAlgorithm
        {
            Identifier = 1000,
            Name = "bad",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.HmacSha256,
        };

        Assert.Throws<InvalidOperationException>(() => CreateCatalog([algorithm]));
    }

    [Fact]
    public void Constructor_MacBoundToEcdsa_Throws()
    {
        var algorithm = new CoseAlgorithm
        {
            Identifier = 1000,
            Name = "bad",
            Kind = CoseAlgorithmKind.Mac,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EcdsaSha256,
        };

        Assert.Throws<InvalidOperationException>(() => CreateCatalog([algorithm]));
    }

    [Fact]
    public void Constructor_ContentEncryptionBoundToEcdsa_IsNotBound()
    {
        var algorithm = new CoseAlgorithm
        {
            Identifier = 1000,
            Name = "bad",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EcdsaSha256,
        };

        var catalog = CreateCatalog([algorithm]);

        Assert.False(catalog.TryGet(1000, out _));
    }

    [Fact]
    public void Constructor_KeyDistributionBoundToEcdsa_IsNotBound()
    {
        var algorithm = new CoseAlgorithm
        {
            Identifier = 1000,
            Name = "bad",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EcdsaSha256,
        };

        var catalog = CreateCatalog([algorithm]);

        Assert.False(catalog.TryGet(1000, out _));
    }

    [Theory]
    [InlineData(CoseAlgorithmKind.Signature, AlgorithmNames.DigitalSignature.EcdsaSha256, 8)]
    [InlineData(CoseAlgorithmKind.Mac, AlgorithmNames.DigitalSignature.HmacSha256, 4)]
    [InlineData(CoseAlgorithmKind.Mac, AlgorithmNames.DigitalSignature.HmacSha256, 33)]
    public void Constructor_UnusableTagSize_Throws(
        CoseAlgorithmKind kind,
        string joseAlgorithmName,
        int tagSize
    )
    {
        var algorithm = new CoseAlgorithm
        {
            Identifier = 1000,
            Name = "bad",
            Kind = kind,
            JoseAlgorithmName = joseAlgorithmName,
            TagSizeBytes = tagSize,
        };

        Assert.Throws<InvalidOperationException>(() => CreateCatalog([algorithm]));
    }

    [Fact]
    public void Constructor_UnavailableJoseAlgorithm_LeavesTheDescriptorOut()
    {
        var algorithm = new CoseAlgorithm
        {
            Identifier = 1000,
            Name = "unavailable",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = "no-such-algorithm",
        };

        var catalog = CreateCatalog([algorithm]);

        Assert.Empty(catalog.Algorithms);
    }

    #endregion
}
