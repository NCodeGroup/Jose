// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using NCode.Jose.Secrets.KeyTypes;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// The options type the startup check of the registered <see cref="IJsonWebKeyProjection"/> instances validates, so the
/// host's options validation runs it when the host starts.
/// </summary>
internal sealed class JsonWebKeyProjectionStartupCheck;

/// <summary>
/// Checks when the host starts that every registered key type that exports a public key has a registered
/// <see cref="IJsonWebKeyProjection"/>, so a key type contributed without one stops the host rather than a later export.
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

        List<string> failures = [];

        foreach (var descriptor in secretKeyTypeCatalog.Descriptors)
        {
            if (!descriptor.SupportsPublicKeyExport)
                continue;

            if (projectionCatalog.TryGet(descriptor.KeyType, out _))
                continue;

            failures.Add(
                $"The key type '{descriptor.KeyType}' supports public key export but has no JSON Web Key projection: "
                    + "register an IJsonWebKeyProjection for it."
            );
        }

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }
}
