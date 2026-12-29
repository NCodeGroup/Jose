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
/// <param name="knownCoseBindings">The bindings of every COSE algorithm that <see cref="CoseAlgorithms"/> describes
/// and the packages implement, those an application registers included.</param>
/// <param name="digests">The registered SD-JWT hash algorithms.</param>
internal sealed class RegisteredAlgorithms(
    IReadOnlyList<Algorithm> algorithms,
    IReadOnlyList<CoseAlgorithmBinding> coseBindings,
    IReadOnlyList<CoseAlgorithmBinding> knownCoseBindings,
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
    /// Gets the bindings of every COSE algorithm that <see cref="CoseAlgorithms"/> describes
    /// and the packages implement, those an application registers included.
    /// </summary>
    public IReadOnlyList<CoseAlgorithmBinding> KnownCoseBindings { get; } =
        knownCoseBindings;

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
    /// Gets the algorithm that implements a COSE algorithm: the registered JOSE algorithm,
    /// or the COSE package's own one for AES-CCM and ChaCha20/Poly1305 (ADR-1734), failing
    /// when there is none.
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
        var found = Find(type, algorithm.JoseAlgorithmName)
            ?? KnownCoseBindings
                .FirstOrDefault(x => x.Algorithm.Identifier == algorithm.Identifier)
                ?.JoseAlgorithm;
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
        await using var provider = Compose(packageCount, withEveryCoseAlgorithm: false);
        await using var known = Compose(packageCount, withEveryCoseAlgorithm: true);
        var collection = provider.GetRequiredService<IAlgorithmCollectionProvider>();
        var cose = provider.GetRequiredService<ICoseAlgorithmCatalog>();
        var knownCose = known.GetRequiredService<ICoseAlgorithmCatalog>();
        var sdJwt = provider.GetRequiredService<ISdJwtDigestAlgorithmCatalog>();
        return new(
            [.. collection.Collection],
            [.. cose.Algorithms],
            [.. knownCose.Algorithms],
            [.. sdJwt.Algorithms]
        );
    }

    /// <summary>
    /// Builds a service provider that registers the first packages of <see cref="Packages"/>
    /// with the COSE and SD-JWT packages, as an application does.
    /// </summary>
    /// <param name="packageCount">How many of the packages to register.</param>
    /// <param name="withEveryCoseAlgorithm"><c>true</c> to also register every COSE algorithm
    /// that <see cref="CoseAlgorithms"/> describes.</param>
    /// <returns>The service provider.</returns>
    private static ServiceProvider Compose(int packageCount, bool withEveryCoseAlgorithm)
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        foreach (var package in Packages.Take(packageCount))
            package.Register(jose);
        var cose = jose.AddCoseLibrary();
        if (withEveryCoseAlgorithm)
        {
            foreach (var algorithm in GetKnownCoseAlgorithms())
                cose.AddCoseAlgorithm(algorithm);
        }

        jose.AddJwtLibrary().AddSdJwt();
        return services.BuildServiceProvider();
    }
}
