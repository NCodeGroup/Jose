// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;
using Microsoft.Extensions.DependencyInjection;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Jose.Algorithms;
using NCode.Jose.EdDsa;
using NCode.Jose.Secp256k1;
using NCode.Jwt;
using NCode.Jwt.SdJwt;
using NCode.Jwt.SdJwt.Digests;
using NCode.Registration;
using NCode.Secrets;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// The JOSE, COSE and SD-JWT algorithms that a composition of the packages registers, read
/// from a service provider that registers them as an application does (ADR-1691).
/// </summary>
/// <param name="algorithms">The registered JOSE algorithms.</param>
/// <param name="coseBindings">The registered COSE algorithms.</param>
/// <param name="digests">The registered SD-JWT hash algorithms.</param>
internal sealed class RegisteredAlgorithms(
    IReadOnlyList<Algorithm> algorithms,
    IReadOnlyList<CoseAlgorithmBinding> coseBindings,
    IReadOnlyList<SdJwtDigestAlgorithm> digests
)
{
    /// <summary>
    /// Gets each package that registers JOSE algorithms of its own, in the order the page
    /// names them: an algorithm, or a key type of one, is the first package's that
    /// registers it.
    /// </summary>
    public static IReadOnlyList<(
        string Name,
        Action<IServiceBuilder<JoseLibrary>> Register
    )> Packages { get; } =
    [
        ("NCode.Jose", static _ => { }),
        ("NCode.Jose.EdDsa", static jose => jose.AddEdDsa()),
        ("NCode.Jose.Secp256k1", static jose => jose.AddSecp256k1()),
    ];

    /// <summary>
    /// Gets the registered JOSE algorithms, in the order they are registered.
    /// </summary>
    public IReadOnlyList<Algorithm> Algorithms { get; } = algorithms;

    /// <summary>
    /// Gets the registered COSE algorithms.
    /// </summary>
    public IReadOnlyList<CoseAlgorithmBinding> CoseBindings { get; } = coseBindings;

    /// <summary>
    /// Gets the registered SD-JWT hash algorithms.
    /// </summary>
    public IReadOnlyList<SdJwtDigestAlgorithm> Digests { get; } = digests;

    /// <summary>
    /// Reads the algorithms of each composition of <see cref="Packages"/>: the first
    /// package alone, the first two, and so on, so the last holds every algorithm.
    /// </summary>
    /// <param name="cancellationToken">The token that cancels the reads.</param>
    /// <returns>One <see cref="RegisteredAlgorithms"/> per package, in its order.</returns>
    public static async ValueTask<RegisteredAlgorithms[]> ReadEachPackageAsync(
        CancellationToken cancellationToken
    )
    {
        var registered = new RegisteredAlgorithms[Packages.Count];
        for (var count = 1; count <= Packages.Count; count++)
            registered[count - 1] = await ReadAsync(count, cancellationToken);
        return registered;
    }

    /// <summary>
    /// Gets every COSE algorithm that <see cref="CoseAlgorithms"/> describes, those that
    /// <c>AddCoseLibrary()</c> doesn't register included.
    /// </summary>
    /// <returns>The descriptors.</returns>
    public static IEnumerable<CoseAlgorithm> GetKnownCoseAlgorithms() =>
        typeof(CoseAlgorithms)
            .GetProperties(BindingFlags.Public | BindingFlags.Static)
            .Select(property => property.GetValue(null))
            .OfType<CoseAlgorithm>();

    /// <summary>
    /// Gets the registered JOSE algorithm of a type and identifier.
    /// </summary>
    /// <param name="type">The type of the algorithm.</param>
    /// <param name="algorithmName">The name of the algorithm.</param>
    /// <returns>The algorithm, or <c>null</c> when none is registered.</returns>
    public Algorithm? Find(AlgorithmType type, string algorithmName) =>
        Algorithms.FirstOrDefault(x => x.Type == type && x.Name == algorithmName);

    /// <summary>
    /// Gets the registered JOSE algorithm that implements a COSE algorithm, failing when
    /// none is registered.
    /// </summary>
    /// <param name="algorithm">The COSE algorithm.</param>
    /// <returns>The JOSE algorithm.</returns>
    public Algorithm FindImplementation(CoseAlgorithm algorithm)
    {
        var type = algorithm.Kind switch
        {
            CoseAlgorithmKind.ContentEncryption => AlgorithmType.AuthenticatedEncryption,
            CoseAlgorithmKind.KeyDistribution => AlgorithmType.KeyManagement,
            _ => AlgorithmType.DigitalSignature,
        };
        var found = Find(type, algorithm.JoseAlgorithmName);
        Assert.NotNull(found);
        return found;
    }

    /// <summary>
    /// Reads the algorithms that the first packages of <see cref="Packages"/> register,
    /// with the COSE and SD-JWT packages.
    /// </summary>
    /// <param name="packageCount">How many of the packages to register.</param>
    /// <param name="cancellationToken">The token that cancels the read.</param>
    /// <returns>The registered algorithms.</returns>
    private static async ValueTask<RegisteredAlgorithms> ReadAsync(
        int packageCount,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        foreach (var package in Packages.Take(packageCount))
            package.Register(jose);
        jose.AddCoseLibrary();
        jose.AddJwtLibrary().AddSdJwt();
        await using var provider = services.BuildServiceProvider();
        var collection = provider.GetRequiredService<IAlgorithmCollectionProvider>();
        var cose = provider.GetRequiredService<ICoseAlgorithmCatalog>();
        var sdJwt = provider.GetRequiredService<ISdJwtDigestAlgorithmCatalog>();
        return new(
            [.. collection.Collection],
            [.. cose.Algorithms],
            [.. sdJwt.Algorithms]
        );
    }
}
