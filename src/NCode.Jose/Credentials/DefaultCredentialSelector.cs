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
/// sign or encrypt, whatever algorithm they fit. Of the active keys that fit, the first in the candidates' order is
/// selected, not the one that activated last.
/// </summary>
// See ADR-1579 decision 3.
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

    private TimeProvider TimeProvider { get; } = timeProvider;

    private bool TryGetCredential<T>(
        string expectedUse,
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

            var criteria = new SecretKeyCriteria { Use = expectedUse, Algorithm = algorithm.Name };
            foreach (var secretKey in candidateKeys.GetActive(criteria, now))
            {
                if (!algorithm.IsKeyCompatible(secretKey))
                    continue;

                credentials = (secretKey, algorithm);
                return true;
            }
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
