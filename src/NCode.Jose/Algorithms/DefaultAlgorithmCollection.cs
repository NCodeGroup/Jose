// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections;
using System.Diagnostics.CodeAnalysis;

namespace NCode.Jose.Algorithms;

/// <summary>
/// Provides a default implementation for the <see cref="IAlgorithmCollection"/> interface.
/// </summary>
internal class DefaultAlgorithmCollection(IEnumerable<Algorithm> items) : IAlgorithmCollection
{
    private Dictionary<(AlgorithmType type, string name), Algorithm> AlgorithmLookup { get; } =
        items.ToDictionary(algorithm => (algorithm.Type, algorithm.Name));

    /// <inheritdoc />
    public int Count => AlgorithmLookup.Count;

    /// <inheritdoc />
    public IEnumerator<Algorithm> GetEnumerator() => AlgorithmLookup.Values.GetEnumerator();

    /// <inheritdoc />
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <inheritdoc />
    public bool TryGetAlgorithm<T>(
        AlgorithmType algorithmType,
        string algorithmName,
        [NotNullWhen(true)] out T? algorithm
    )
        where T : Algorithm
    {
        if (
            AlgorithmLookup.TryGetValue((algorithmType, algorithmName), out var baseAlgorithm)
            && baseAlgorithm is T typedAlgorithm
        )
        {
            algorithm = typedAlgorithm;
            return true;
        }

        algorithm = default;
        return false;
    }

    /// <inheritdoc />
    public bool TryGetSignatureAlgorithm(
        string algorithmName,
        [NotNullWhen(true)] out SignatureAlgorithm? algorithm
    ) => TryGetAlgorithm(AlgorithmType.DigitalSignature, algorithmName, out algorithm);

    /// <inheritdoc />
    public bool TryGetKeyManagementAlgorithm(
        string algorithmName,
        [NotNullWhen(true)] out KeyManagementAlgorithm? algorithm
    ) => TryGetAlgorithm(AlgorithmType.KeyManagement, algorithmName, out algorithm);

    /// <inheritdoc />
    public bool TryGetAuthenticatedEncryptionAlgorithm(
        string algorithmName,
        [NotNullWhen(true)] out AuthenticatedEncryptionAlgorithm? algorithm
    ) => TryGetAlgorithm(AlgorithmType.AuthenticatedEncryption, algorithmName, out algorithm);

    /// <inheritdoc />
    public bool TryGetCompressionAlgorithm(
        string algorithmName,
        [NotNullWhen(true)] out CompressionAlgorithm? algorithm
    ) => TryGetAlgorithm(AlgorithmType.Compression, algorithmName, out algorithm);
}
