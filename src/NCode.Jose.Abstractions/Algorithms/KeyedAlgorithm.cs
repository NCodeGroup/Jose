// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Jose.Algorithms;

/// <summary>
/// Common abstractions for all <c>JOSE</c> algorithms that use a <c>SecretKey</c>.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
[PublicAPI]
public abstract class KeyedAlgorithm : Algorithm
{
    /// <summary>
    /// Gets the types of key that the current cryptographic algorithm accepts, each with the sizes it accepts keys of
    /// that type in, in the order of preference. Most algorithms accept one key type; one whose name serves several,
    /// such as <c>ECDH-ES</c> over <c>EC</c> and <c>OKP</c> keys (RFC 8037 §3.2), lists each of them. The first is the
    /// one a key is provisioned as when nothing else selects one.
    /// </summary>
    // See ADR-1389.
    public abstract IReadOnlyList<AlgorithmKeyType> KeyTypes { get; }

    /// <summary>
    /// Gets the first of <see cref="KeyTypes"/> that keys of the specified runtime type are of.
    /// </summary>
    /// <param name="keyClrType">The runtime type of a key.</param>
    /// <param name="algorithmKeyType">When this method returns <c>true</c>, the matching key type.</param>
    /// <returns><c>true</c> when the algorithm accepts keys of the type; otherwise, <c>false</c>.</returns>
    public bool TryGetKeyType(
        Type keyClrType,
        [NotNullWhen(true)] out AlgorithmKeyType? algorithmKeyType
    )
    {
        ArgumentNullException.ThrowIfNull(keyClrType);

        foreach (var candidate in KeyTypes)
        {
            if (candidate.Accepts(keyClrType))
            {
                algorithmKeyType = candidate;
                return true;
            }
        }

        algorithmKeyType = null;
        return false;
    }

    /// <summary>
    /// Determines whether every key type the algorithm accepts derives from <typeparamref name="TKey"/>, for example
    /// whether the algorithm is keyed only by asymmetric keys.
    /// </summary>
    /// <typeparam name="TKey">The base <c>SecretKey</c> type.</typeparam>
    /// <returns><c>true</c> when the algorithm accepts at least one key type and each derives from
    /// <typeparamref name="TKey"/>; otherwise, <c>false</c>.</returns>
    public bool AcceptsOnly<TKey>()
        where TKey : SecretKey
    {
        if (KeyTypes.Count == 0)
            return false;

        foreach (var algorithmKeyType in KeyTypes)
        {
            if (!typeof(TKey).IsAssignableFrom(algorithmKeyType.KeyClrType))
                return false;
        }

        return true;
    }

    /// <summary>
    /// Determines whether a secret key can be used with this algorithm. The default checks the key against the first of
    /// <see cref="KeyTypes"/> that its runtime type is of, with <see cref="AlgorithmKeyType.IsKeyCompatible"/>: its
    /// size, and for a key type on curves its curve, must be one that key type accepts. An algorithm overrides it only
    /// to add a check its key types cannot express, such as a key agreement that must serve the key.
    /// </summary>
    /// <param name="secretKey">The <c>SecretKey</c> to check.</param>
    /// <returns><c>true</c> if the key can be used with this algorithm; otherwise, <c>false</c>.</returns>
    public virtual bool IsKeyCompatible(SecretKey secretKey)
    {
        ArgumentNullException.ThrowIfNull(secretKey);

        var secretKeyType = secretKey.GetType();
        return TryGetKeyType(secretKeyType, out var algorithmKeyType)
            && algorithmKeyType.IsKeyCompatible(secretKey);
    }

    /// <summary>
    /// Gets a secret key as the type the algorithm uses it as, once it passes the one check of a key's type, size and
    /// curve, <see cref="AlgorithmKeyType.IsKeyCompatible"/>, against the first of <see cref="KeyTypes"/> that its
    /// runtime type is of. Every algorithm checks the key it is given with it before it uses the key. It checks the key
    /// type directly and doesn't consult an override of <see cref="IsKeyCompatible"/>.
    /// </summary>
    /// <param name="secretKey">The <see cref="SecretKey"/> to check.</param>
    /// <typeparam name="TKey">The type the algorithm uses the key as.</typeparam>
    /// <returns>The secret key as <typeparamref name="TKey"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="secretKey"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">The key is not a <typeparamref name="TKey"/>, the algorithm accepts no key
    /// of its type, or its size or curve is not one the algorithm accepts.</exception>
    // See ADR-1720.
    public TKey GetCompatibleKey<TKey>(SecretKey secretKey)
        where TKey : SecretKey
    {
        ArgumentNullException.ThrowIfNull(secretKey);

        var secretKeyType = secretKey.GetType();
        if (secretKey is not TKey typedSecretKey)
        {
            throw new ArgumentException(
                $"The secret key was expected to be a type of '{typeof(TKey).FullName}', but '{secretKeyType.FullName}' was given instead.",
                nameof(secretKey)
            );
        }

        if (!TryGetKeyType(secretKeyType, out var algorithmKeyType))
        {
            throw new ArgumentException(
                $"The secret key of type '{secretKeyType.FullName}' is not a type of key that this cryptographic algorithm accepts.",
                nameof(secretKey)
            );
        }

        if (!algorithmKeyType.IsLegalSize(secretKey.KeySizeBits))
        {
            throw new ArgumentException(
                "The secret key does not have a valid size for this cryptographic algorithm.",
                nameof(secretKey)
            );
        }

        if (!algorithmKeyType.IsKeyCompatible(secretKey))
        {
            throw new ArgumentException(
                "The secret key is not on a curve that this cryptographic algorithm accepts.",
                nameof(secretKey)
            );
        }

        return typedSecretKey;
    }
}
