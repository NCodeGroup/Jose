// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using NCode.Jose.Secrets.KeyTypes;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Checks when the host starts that every registered key type that exports a public key has a registered
/// <see cref="IJsonWebKeyProjection"/>, so a key type contributed without one stops the host rather than a later
/// export.
/// </summary>
// See ADR-1592.
internal sealed class JsonWebKeyProjectionStartupValidator(
    ISecretKeyTypeCatalog secretKeyTypeCatalog,
    IJsonWebKeyProjectionCatalog projectionCatalog
) : IValidateOptions<JsonWebKeyProjectionStartupCheck>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, JsonWebKeyProjectionStartupCheck options)
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string>? failures = null;

        foreach (var descriptor in secretKeyTypeCatalog.Descriptors)
        {
            if (!descriptor.SupportsPublicKeyExport)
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
}
