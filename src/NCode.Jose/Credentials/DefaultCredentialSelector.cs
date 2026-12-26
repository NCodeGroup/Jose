// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using NCode.Jose.Algorithms;
using NCode.Secrets;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;
using AlgorithmType = NCode.Jose.Algorithms.AlgorithmType;
using IAlgorithmCollection = NCode.Jose.Algorithms.IAlgorithmCollection;
using KeyedAlgorithm = NCode.Jose.Algorithms.KeyedAlgorithm;
using KeyManagementAlgorithm = NCode.Jose.Algorithms.KeyManagementAlgorithm;
using SignatureAlgorithm = NCode.Jose.Algorithms.SignatureAlgorithm;

namespace NCode.Jose.Credentials;

/// <summary>
/// Provides the default implementation of the <see cref="ICredentialSelector"/> abstraction. A key is selected only
/// while it is in its active window: a key published ahead of its activation, a retired key and an expired key never
/// sign or encrypt, whatever algorithm they fit. For the first preferred algorithm that accepts an active key, the
/// current key of the active keys it accepts is selected: the one that activated last, where a key without an
/// activation instant counts as the earliest and keys that activated at the same instant go in the candidates'
/// order. A signing key must hold its private half.
/// </summary>
// See ADR-1579 decision 3, as ADR-1722 amends it.
internal class DefaultCredentialSelector(TimeProvider timeProvider) : ICredentialSelector
{
    private static bool TryGetAlgorithm<T>(
        AlgorithmType algorithmType,
        IAlgorithmCollection candidateAlgorithms,
        IReadOnlyCollection<string> preferredAlgorithms,
        [MaybeNullWhen(false)] out T algorithm
    )
        where T : Algorithm
    {
        foreach (var algorithmName in preferredAlgorithms)
        {
            if (candidateAlgorithms.TryGetAlgorithm(algorithmType, algorithmName, out algorithm))
            {
                return true;
            }
        }

        algorithm = default;
        return false;
    }

    /// <summary>
    /// Returns the keys of <paramref name="secretKeys"/> that <paramref name="algorithm"/> accepts, in their order.
    /// </summary>
    /// <param name="secretKeys">The keys to filter, which are enumerated once, lazily.</param>
    /// <param name="algorithm">The algorithm whose <c>IsKeyCompatible</c> accepts or refuses each key.</param>
    /// <returns>The accepted keys in the order of <paramref name="secretKeys"/>, which breaks ties between keys that activated at the same instant.</returns>
    private static IEnumerable<SecretKey> GetCompatibleKeys(
        IEnumerable<SecretKey> secretKeys,
        KeyedAlgorithm algorithm
    )
    {
        foreach (var secretKey in secretKeys)
        {
            if (algorithm.IsKeyCompatible(secretKey))
                yield return secretKey;
        }
    }

    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Selects the credentials for the first preferred algorithm that accepts an active key: the current key, the one
    /// that activated last, of the active keys that match <paramref name="expectedUse"/> and that the algorithm accepts.
    /// </summary>
    /// <param name="expectedUse">The key use the keys must match, such as signing or encryption.</param>
    /// <param name="requirePrivateKey">Whether a key must hold its private half, which signing requires.</param>
    /// <param name="algorithmType">The type of the algorithms to try.</param>
    /// <param name="candidateAlgorithms">The algorithms that can be selected.</param>
    /// <param name="preferredAlgorithms">The algorithm names in order of preference.</param>
    /// <param name="candidateKeys">The keys to choose from.</param>
    /// <param name="credentials">The selected key and algorithm, when this method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when a key and an algorithm were selected; otherwise, <see langword="false"/>.</returns>
    private bool TryGetCredential<T>(
        string expectedUse,
        bool requirePrivateKey,
        AlgorithmType algorithmType,
        IAlgorithmCollection candidateAlgorithms,
        IReadOnlyCollection<string> preferredAlgorithms,
        IReadOnlyCollection<SecretKey> candidateKeys,
        out (SecretKey SecretKey, T Algorithm) credentials
    )
        where T : KeyedAlgorithm
    {
        var now = TimeProvider.GetUtcNow();

        foreach (var algorithmName in preferredAlgorithms)
        {
            if (
                !candidateAlgorithms.TryGetAlgorithm<T>(
                    algorithmType,
                    algorithmName,
                    out var algorithm
                )
            )
                continue;

            var criteria = new SecretKeyCriteria
            {
                Use = expectedUse,
                Algorithm = algorithm.Name,
                RequirePrivateKey = requirePrivateKey,
            };
            var activeKeys = candidateKeys.GetActive(criteria, now);
            var compatibleKeys = GetCompatibleKeys(activeKeys, algorithm);
            if (!compatibleKeys.TryGetCurrent(criteria, now, out var secretKey))
                continue;

            credentials = (secretKey, algorithm);
            return true;
        }

        credentials = default;
        return false;
    }

    /// <inheritdoc />
    public bool TryGetSigningCredentials(
        IAlgorithmCollection candidateAlgorithms,
        IReadOnlyCollection<string> preferredSignatureAlgorithms,
        IReadOnlyCollection<SecretKey> candidateKeys,
        [NotNullWhen(true)] out JoseSigningCredentials? credentials
    )
    {
        if (
            !TryGetCredential<SignatureAlgorithm>(
                SecretKeyUses.Signature,
                requirePrivateKey: true,
                AlgorithmType.DigitalSignature,
                candidateAlgorithms,
                preferredSignatureAlgorithms,
                candidateKeys,
                out var signing
            )
        )
        {
            credentials = null;
            return false;
        }

        credentials = new JoseSigningCredentials(signing.SecretKey, signing.Algorithm);
        return true;
    }

    /// <inheritdoc />
    public bool TryGetEncryptionCredentials(
        IAlgorithmCollection candidateAlgorithms,
        IReadOnlyCollection<string> preferredKeyManagementAlgorithms,
        IReadOnlyCollection<string> preferredAuthenticatedEncryptionAlgorithms,
        IReadOnlyCollection<string> preferredCompressionAlgorithms,
        IReadOnlyCollection<SecretKey> candidateKeys,
        [NotNullWhen(true)] out JoseEncryptionCredentials? credentials
    )
    {
        if (
            !TryGetCredential<KeyManagementAlgorithm>(
                SecretKeyUses.Encryption,
                requirePrivateKey: false,
                AlgorithmType.KeyManagement,
                candidateAlgorithms,
                preferredKeyManagementAlgorithms,
                candidateKeys,
                out var keyManagement
            )
        )
        {
            credentials = null;
            return false;
        }

        if (
            !TryGetAlgorithm<AuthenticatedEncryptionAlgorithm>(
                AlgorithmType.AuthenticatedEncryption,
                candidateAlgorithms,
                preferredAuthenticatedEncryptionAlgorithms,
                out var authenticatedEncryptionAlgorithm
            )
        )
        {
            credentials = null;
            return false;
        }

        TryGetAlgorithm<CompressionAlgorithm>(
            AlgorithmType.Compression,
            candidateAlgorithms,
            preferredCompressionAlgorithms,
            out var compressionAlgorithm
        );

        credentials = new JoseEncryptionCredentials(
            keyManagement.SecretKey,
            keyManagement.Algorithm,
            authenticatedEncryptionAlgorithm,
            compressionAlgorithm
        );
        return true;
    }
}
