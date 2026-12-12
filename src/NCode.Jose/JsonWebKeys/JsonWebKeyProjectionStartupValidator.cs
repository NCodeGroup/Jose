// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using NCode.Jose.Algorithms;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Checks when the host starts that every registered key type that exports a public key, and that a registered
/// <see cref="KeyedAlgorithm"/> accepts, has a registered <see cref="IJsonWebKeyProjection"/>, so a key type
/// contributed for JOSE without one stops the host rather than a later export. A key type no algorithm accepts needs
/// no projection.
/// </summary>
// See ADR-1592 and ADR-1610 decision 2.
internal sealed class JsonWebKeyProjectionStartupValidator(
    ISecretKeyTypeCatalog secretKeyTypeCatalog,
    IJsonWebKeyProjectionCatalog projectionCatalog,
    IAlgorithmCollectionProvider algorithmCollectionProvider
) : IValidateOptions<JsonWebKeyProjectionStartupCheck>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, JsonWebKeyProjectionStartupCheck options)
    {
        ArgumentNullException.ThrowIfNull(options);

        // An exception to csharp.instructions.md's rule that an options validator reads only dependency-free
        // registrations: only its registration and this validator name JsonWebKeyProjectionStartupCheck, so no
        // service that builds the algorithm collection reads IOptions<JsonWebKeyProjectionStartupCheck>, and
        // building it here can't deadlock (ADR-1610 decision 2).
        var algorithms = algorithmCollectionProvider.Collection;
        List<string>? failures = null;

        foreach (var descriptor in secretKeyTypeCatalog.Descriptors)
        {
            if (!descriptor.SupportsPublicKeyExport)
                continue;

            if (!IsAcceptedByAnAlgorithm(algorithms, descriptor.KeyClrType))
                continue;

            if (projectionCatalog.TryGet(descriptor.KeyType, out _))
                continue;

            failures ??= [];
            failures.Add(
                $"The key type '{descriptor.KeyType}' supports public key export but has no JSON Web Key projection: "
                    + "register an IJsonWebKeyProjection for it."
            );
        }

        return failures is null
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Determines whether a registered <see cref="KeyedAlgorithm"/> accepts keys of the specified runtime type.
    /// </summary>
    /// <param name="algorithms">The registered algorithms.</param>
    /// <param name="keyClrType">The runtime type of a key type's keys.</param>
    /// <returns><c>true</c> when one of the algorithms lists an <see cref="AlgorithmKeyType"/> that accepts
    /// <paramref name="keyClrType"/>; otherwise, <c>false</c>.</returns>
    private static bool IsAcceptedByAnAlgorithm(IAlgorithmCollection algorithms, Type keyClrType) =>
        algorithms
            .OfType<KeyedAlgorithm>()
            .Any(algorithm => algorithm.KeyTypes.Any(keyType => keyType.Accepts(keyClrType)));
}
