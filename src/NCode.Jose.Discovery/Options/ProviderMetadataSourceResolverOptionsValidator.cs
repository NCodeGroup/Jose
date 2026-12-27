// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jose.Discovery.Options;

/// <summary>
/// Validates <see cref="ProviderMetadataSourceResolverOptions"/> when the host starts, so a limit that would keep no
/// source stops the host rather than the first lookup.
/// </summary>
// See ADR-1727 decision 5.
internal class ProviderMetadataSourceResolverOptionsValidator
    : IValidateOptions<ProviderMetadataSourceResolverOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(
        string? name,
        ProviderMetadataSourceResolverOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(options);

        if (options.MaxSources >= 1)
        {
            return ValidateOptionsResult.Success;
        }

        // The options are configured in code, so the failure names the property and the value it refuses.
        return ValidateOptionsResult.Fail(
            $"{nameof(ProviderMetadataSourceResolverOptions)}.{nameof(ProviderMetadataSourceResolverOptions.MaxSources)} "
                + $"must be at least 1; it is {options.MaxSources}."
        );
    }
}
