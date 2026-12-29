// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using NCode.Cose.Algorithms.ContentEncryption;
using NCode.Jose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Algorithms;

/// <summary>
/// Provides the default implementation of <see cref="ICoseAlgorithmCatalog"/>: the registered
/// <see cref="CoseAlgorithm"/> descriptors composed with the JOSE algorithm collection and validated as a whole when
/// the catalog is composed. A descriptor whose JOSE algorithm is not registered is left out; a descriptor that names a
/// JOSE algorithm of the wrong class, or that repeats an identifier, fails the composition rather than a later message.
/// </summary>
// See ADR-1409 and ADR-1734.
internal class DefaultCoseAlgorithmCatalog : ICoseAlgorithmCatalog
{
    private const int MinimumTagSizeBytes = 8;

    private FrozenDictionary<int, CoseAlgorithmBinding> BindingsByIdentifier { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultCoseAlgorithmCatalog"/> class.
    /// </summary>
    /// <param name="algorithms">The registered COSE algorithm descriptors.</param>
    /// <param name="algorithmCollectionProvider">The provider of the JOSE algorithms.</param>
    /// <param name="ecdhHkdfs">The ECDH algorithms with HKDF that the COSE package implements itself.</param>
    /// <param name="keyAgreements">The registered ECDH key agreements, which those algorithms use.</param>
    /// <exception cref="InvalidOperationException">A descriptor is <c>null</c>, has an empty name or JOSE algorithm
    /// code, repeats an identifier, has a tag size it may not have, or is bound to a JOSE algorithm of another
    /// class, or an ECDH algorithm with HKDF is <c>null</c>, has an empty name or repeats a name.</exception>
    public DefaultCoseAlgorithmCatalog(
        IEnumerable<CoseAlgorithm> algorithms,
        IAlgorithmCollectionProvider algorithmCollectionProvider,
        IEnumerable<CoseEcdhHkdf> ecdhHkdfs,
        IEnumerable<IEcdhKeyAgreement> keyAgreements
    )
    {
        ArgumentNullException.ThrowIfNull(algorithms);
        ArgumentNullException.ThrowIfNull(algorithmCollectionProvider);
        ArgumentNullException.ThrowIfNull(ecdhHkdfs);
        ArgumentNullException.ThrowIfNull(keyAgreements);

        var joseAlgorithms = algorithmCollectionProvider.Collection;
        var ecdhAlgorithms = NewEcdhAlgorithms([.. ecdhHkdfs], [.. keyAgreements], joseAlgorithms);

        var seen = new HashSet<int>();
        var bindings = new Dictionary<int, CoseAlgorithmBinding>();
        foreach (var algorithm in algorithms)
        {
            if (algorithm is null)
                throw new InvalidOperationException("A registered COSE algorithm is null.");

            if (!seen.Add(algorithm.Identifier))
                throw new InvalidOperationException(
                    $"The COSE algorithm identifier {algorithm.Identifier} is registered more than once."
                );

            if (string.IsNullOrWhiteSpace(algorithm.Name))
                throw new InvalidOperationException(
                    $"The COSE algorithm {algorithm.Identifier} has an empty name."
                );

            if (string.IsNullOrWhiteSpace(algorithm.JoseAlgorithmName))
                throw new InvalidOperationException(
                    $"The COSE algorithm {algorithm.Identifier} names no JOSE algorithm."
                );

            if (algorithm.TagSizeBytes is not null && algorithm.Kind != CoseAlgorithmKind.Mac)
                throw new InvalidOperationException(
                    $"The COSE algorithm {algorithm.Identifier} has a tag size but is not a message authentication code."
                );

            var algorithmType = algorithm.Kind switch
            {
                CoseAlgorithmKind.Signature or CoseAlgorithmKind.Mac =>
                    AlgorithmType.DigitalSignature,
                CoseAlgorithmKind.ContentEncryption => AlgorithmType.AuthenticatedEncryption,
                CoseAlgorithmKind.KeyDistribution => AlgorithmType.KeyManagement,
                _ => throw new InvalidOperationException(
                    $"The COSE algorithm {algorithm.Identifier} has an unknown kind."
                ),
            };

            var joseAlgorithm = FindImplementation(
                joseAlgorithms,
                algorithmType,
                algorithm,
                ecdhAlgorithms
            );
            if (joseAlgorithm is null)
                continue;

            EnsureFits(algorithm, joseAlgorithm);
            var binding = new CoseAlgorithmBinding(algorithm, joseAlgorithm);
            bindings.Add(algorithm.Identifier, binding);
        }

        BindingsByIdentifier = bindings.ToFrozenDictionary();
    }

    /// <inheritdoc />
    public IReadOnlyCollection<CoseAlgorithmBinding> Algorithms => BindingsByIdentifier.Values;

    /// <inheritdoc />
    public bool TryGet(int identifier, [NotNullWhen(true)] out CoseAlgorithmBinding? binding) =>
        BindingsByIdentifier.TryGetValue(identifier, out binding);

    /// <summary>
    /// Builds the COSE package's own ECDH algorithms with HKDF by name, over the registered key agreements, or none when
    /// no key agreement is registered; one with a key wrap is left out when the JOSE key wrap it names is not
    /// registered.
    /// </summary>
    /// <param name="ecdhHkdfs">The registered ECDH algorithms with HKDF; none may be null, unnamed or share a name.</param>
    /// <param name="keyAgreements">The registered ECDH key agreements.</param>
    /// <param name="joseAlgorithms">The registered JOSE algorithms, which hold the AES key wraps.</param>
    /// <returns>The algorithms by name.</returns>
    /// <exception cref="InvalidOperationException">An ECDH algorithm with HKDF is null, has an empty name or shares its
    /// name with another.</exception>
    // See ADR-1735, ADR-1736 and ADR-1742.
    private static Dictionary<string, CoseEcdhAlgorithm> NewEcdhAlgorithms(
        IReadOnlyCollection<CoseEcdhHkdf> ecdhHkdfs,
        IReadOnlyCollection<IEcdhKeyAgreement> keyAgreements,
        IAlgorithmCollection joseAlgorithms
    )
    {
        var ecdhAlgorithms = new Dictionary<string, CoseEcdhAlgorithm>(StringComparer.Ordinal);
        foreach (var hkdf in ecdhHkdfs)
        {
            if (hkdf is null)
                throw new InvalidOperationException("A registered COSE ECDH algorithm is null.");

            if (string.IsNullOrWhiteSpace(hkdf.Name))
                throw new InvalidOperationException(
                    "A registered COSE ECDH algorithm has an empty name."
                );

            if (ecdhAlgorithms.ContainsKey(hkdf.Name))
                throw new InvalidOperationException(
                    $"The COSE ECDH algorithm '{hkdf.Name}' is registered more than once."
                );

            KeyManagementAlgorithm? keyWrapAlgorithm = null;
            if (
                hkdf.KeyWrap is not null
                && !joseAlgorithms.TryGetAlgorithm(
                    AlgorithmType.KeyManagement,
                    hkdf.KeyWrap.Name,
                    out keyWrapAlgorithm
                )
            )
                continue;

            var algorithm = new CoseEcdhAlgorithm(
                hkdf.Name,
                hkdf.HashAlgorithmName,
                keyAgreements,
                hkdf.KeyWrap,
                keyWrapAlgorithm,
                hkdf.IsStatic
            );
            ecdhAlgorithms.Add(hkdf.Name, algorithm);
        }

        // Without a key agreement no ECDH algorithm has an implementation to bind.
        if (keyAgreements.Count == 0)
            ecdhAlgorithms.Clear();

        return ecdhAlgorithms;
    }

    /// <summary>
    /// Finds the algorithm that implements a descriptor: the JOSE algorithm it names, or else the COSE package's own
    /// ECDH algorithm of that name for a key distribution descriptor.
    /// </summary>
    /// <param name="joseAlgorithms">The registered JOSE algorithms.</param>
    /// <param name="algorithmType">The type of algorithm the descriptor's kind needs.</param>
    /// <param name="algorithm">The COSE descriptor.</param>
    /// <param name="ecdhAlgorithms">The COSE package's own ECDH algorithms by name.</param>
    /// <returns>The implementation, or <c>null</c> when none is registered.</returns>
    // See ADR-1735.
    private static Algorithm? FindImplementation(
        IAlgorithmCollection joseAlgorithms,
        AlgorithmType algorithmType,
        CoseAlgorithm algorithm,
        Dictionary<string, CoseEcdhAlgorithm> ecdhAlgorithms
    )
    {
        if (
            joseAlgorithms.TryGetAlgorithm<Algorithm>(
                algorithmType,
                algorithm.JoseAlgorithmName,
                out var joseAlgorithm
            )
        )
            return joseAlgorithm;

        // See ADR-1734: AES-CCM and ChaCha20/Poly1305 are the COSE package's own, never JOSE's.
        if (
            algorithm.Kind == CoseAlgorithmKind.ContentEncryption
            && CoseContentEncryptionAlgorithm.TryGet(algorithm.JoseAlgorithmName, out var own)
        )
            return own;

        if (algorithm.Kind != CoseAlgorithmKind.KeyDistribution)
            return null;

        return ecdhAlgorithms.GetValueOrDefault(algorithm.JoseAlgorithmName);
    }

    private static void EnsureFits(CoseAlgorithm algorithm, Algorithm joseAlgorithm)
    {
        var fits = algorithm.Kind switch
        {
            CoseAlgorithmKind.Signature => joseAlgorithm is SignatureAlgorithm signature
                && signature.AcceptsOnly<AsymmetricSecretKey>(),
            CoseAlgorithmKind.Mac => joseAlgorithm is SignatureAlgorithm mac
                && mac.AcceptsOnly<SymmetricSecretKey>(),
            CoseAlgorithmKind.ContentEncryption => joseAlgorithm
                is AuthenticatedEncryptionAlgorithm,
            _ => joseAlgorithm is KeyManagementAlgorithm,
        };

        if (!fits)
            throw new InvalidOperationException(
                $"The COSE algorithm {algorithm.Identifier} is bound to the JOSE algorithm '{joseAlgorithm.Name}', which is not a {algorithm.Kind} algorithm."
            );

        if (
            algorithm.TagSizeBytes is { } tagSize
            && joseAlgorithm is SignatureAlgorithm macAlgorithm
            && (tagSize < MinimumTagSizeBytes || tagSize > macAlgorithm.GetSignatureSizeBytes(0))
        )
        {
            var maximumTagSize = macAlgorithm.GetSignatureSizeBytes(0);
            throw new InvalidOperationException(
                $"The COSE algorithm {algorithm.Identifier} has a tag size of {tagSize} bytes, which is outside {MinimumTagSizeBytes} to {maximumTagSize}."
            );
        }
    }
}
