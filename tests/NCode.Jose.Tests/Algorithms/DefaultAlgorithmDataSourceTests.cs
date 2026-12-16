// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Algorithms.KeyManagement;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Tests.Algorithms;

public class DefaultAlgorithmDataSourceTests : BaseTests
{
    private const string BrainpoolName = "X-ES256-BP";

    #region Helpers

    private static EccCurveSpecification Brainpool256 { get; } =
        new()
        {
            CurveName = "brainpoolP256r1",
            CurveSizeBits = 256,
            Curve = ECCurve.NamedCurves.brainpoolP256r1,
            Domain = EccCurveDomain.FromCurve(ECCurve.NamedCurves.brainpoolP256r1),
        };

    private static EccSignatureAlgorithmSpecification CreateSpecification(string algorithmName) =>
        new()
        {
            Name = algorithmName,
            Curve = Brainpool256,
            HashAlgorithmName = HashAlgorithmName.SHA256,
        };

    private static ServiceProvider BuildServiceProvider(
        params IEnumerable<EccSignatureAlgorithmSpecification> specifications
    )
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        serviceCollection.AddSingleton(Brainpool256);
        foreach (var specification in specifications)
        {
            serviceCollection.AddSingleton(specification);
        }

        return serviceCollection.BuildServiceProvider();
    }

    private static IAlgorithmCollection GetCollection(IServiceProvider serviceProvider) =>
        serviceProvider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;

    // The service provider's key factory names the key's curve from the curve catalog the test registers into.
    private static EccSecretKey CreateKey(IServiceProvider serviceProvider, ECCurve curve)
    {
        using var key = ECDsa.Create(curve);
        return serviceProvider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateEcc(new KeyMetadata { KeyId = "keyId" }, key);
    }

    #endregion

    #region Collection Tests

    [Theory]
    [InlineData("ES256", "P-256", 256)]
    [InlineData("ES384", "P-384", 384)]
    [InlineData("ES512", "P-521", 521)]
    public async Task Collection_BuiltInEcdsaAlgorithms_NameTheirCurve(
        string algorithmName,
        string curve,
        int keySizeBits
    )
    {
        await using var serviceProvider = BuildServiceProvider();

        Assert.True(
            GetCollection(serviceProvider)
                .TryGetSignatureAlgorithm(algorithmName, out var algorithm)
        );
        var keyType = Assert.Single(algorithm.KeyTypes);
        var named = Assert.Single(keyType.Curves);
        Assert.Equal(curve, named.Name);
        Assert.Equal(keySizeBits, named.KeySizeBits);
        Assert.True(keyType.IsLegalSize(keySizeBits));
    }

    // Each default is OWASP's count for the algorithm's hash, and each maximum twice it (ADR-1695).
    [Theory]
    [InlineData("PBES2-HS256+A128KW", 600_000, 1_200_000)]
    [InlineData("PBES2-HS384+A192KW", 220_000, 440_000)]
    [InlineData("PBES2-HS512+A256KW", 220_000, 440_000)]
    public async Task Collection_BuiltInPbes2Algorithms_TakeTheirIterationCounts(
        string algorithmName,
        int defaultIterationCount,
        int maximumIterationCount
    )
    {
        await using var serviceProvider = BuildServiceProvider();

        Assert.True(
            GetCollection(serviceProvider)
                .TryGetKeyManagementAlgorithm(algorithmName, out var algorithm)
        );
        var pbes2 = Assert.IsType<Pbes2KeyManagementAlgorithm>(algorithm);
        Assert.Equal(defaultIterationCount, pbes2.DefaultIterationCount);
        Assert.Equal(maximumIterationCount, pbes2.MaxIterationCount);
    }

    [Fact]
    public async Task Collection_WhenEcdsaAlgorithmIsRegistered_ServesItBoundToItsCurve()
    {
        await using var serviceProvider = BuildServiceProvider(CreateSpecification(BrainpoolName));

        Assert.True(
            GetCollection(serviceProvider)
                .TryGetSignatureAlgorithm(BrainpoolName, out var algorithm)
        );
        Assert.Equal(
            "brainpoolP256r1",
            Assert.Single(Assert.Single(algorithm.KeyTypes).Curves).Name
        );
        Assert.True(
            algorithm.IsKeyCompatible(
                CreateKey(serviceProvider, ECCurve.NamedCurves.brainpoolP256r1)
            )
        );
        Assert.False(
            algorithm.IsKeyCompatible(CreateKey(serviceProvider, ECCurve.NamedCurves.nistP256))
        );
    }

    [Fact]
    public async Task Collection_WhenEcdsaAlgorithmIsRegistered_KeepsEs256BoundToP256()
    {
        await using var serviceProvider = BuildServiceProvider(CreateSpecification(BrainpoolName));

        Assert.True(
            GetCollection(serviceProvider).TryGetSignatureAlgorithm("ES256", out var es256)
        );
        Assert.False(
            es256.IsKeyCompatible(CreateKey(serviceProvider, ECCurve.NamedCurves.brainpoolP256r1))
        );
    }

    // A key on a curve the catalog does not hold cannot be generated, imported or named, so the algorithm is refused.
    [Fact]
    public async Task Collection_WhenEcdsaAlgorithmsCurveIsNotRegistered_Throws()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        serviceCollection.AddSingleton(CreateSpecification(BrainpoolName));
        await using var serviceProvider = serviceCollection.BuildServiceProvider();

        var exception = Assert.Throws<InvalidOperationException>(() =>
            GetCollection(serviceProvider)
        );
        Assert.Contains("'brainpoolP256r1'", exception.Message, StringComparison.Ordinal);
    }

    // The curve is matched by its OID too, so a specification that names a registered curve but is on another one is
    // refused.
    [Fact]
    public async Task Collection_WhenEcdsaAlgorithmsCurveHasARegisteredNameButAnotherOid_Throws()
    {
        await using var serviceProvider = BuildServiceProvider(
            new EccSignatureAlgorithmSpecification
            {
                Name = BrainpoolName,
                Curve = new EccCurveSpecification
                {
                    CurveName = "P-256",
                    CurveSizeBits = 256,
                    Curve = ECCurve.NamedCurves.brainpoolP256r1,
                    Domain = EccCurveDomain.FromCurve(ECCurve.NamedCurves.brainpoolP256r1),
                },
                HashAlgorithmName = HashAlgorithmName.SHA256,
            }
        );

        var exception = Assert.Throws<InvalidOperationException>(() =>
            GetCollection(serviceProvider)
        );
        Assert.Contains($"'{BrainpoolName}'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Collection_WhenRegisteredNameIsABuiltInOne_Throws()
    {
        await using var serviceProvider = BuildServiceProvider(CreateSpecification("ES256"));

        var exception = Assert.Throws<InvalidOperationException>(() =>
            GetCollection(serviceProvider)
        );
        Assert.Contains("'ES256'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Collection_WhenTwoRegisteredAlgorithmsShareAName_Throws()
    {
        await using var serviceProvider = BuildServiceProvider(
            CreateSpecification(BrainpoolName),
            CreateSpecification(BrainpoolName)
        );

        var exception = Assert.Throws<InvalidOperationException>(() =>
            GetCollection(serviceProvider)
        );
        Assert.Contains($"'{BrainpoolName}'", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public async Task Collection_WhenRegisteredNameIsEmptyOrWhitespace_Throws(string algorithmName)
    {
        await using var serviceProvider = BuildServiceProvider(CreateSpecification(algorithmName));

        var exception = Assert.Throws<InvalidOperationException>(() =>
            GetCollection(serviceProvider)
        );
        Assert.Contains("empty or whitespace name", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Collection_WhenRegisteredSpecificationIsNull_Throws()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        serviceCollection.AddSingleton<EccSignatureAlgorithmSpecification>(_ => null!);
        await using var serviceProvider = serviceCollection.BuildServiceProvider();

        var exception = Assert.Throws<InvalidOperationException>(() =>
            GetCollection(serviceProvider)
        );
        Assert.Contains("specification is null", exception.Message, StringComparison.Ordinal);
    }

    #endregion
}
