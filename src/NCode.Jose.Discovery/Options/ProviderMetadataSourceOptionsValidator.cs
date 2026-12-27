// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Providers;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.Options;

/// <summary>
/// Validates <see cref="ProviderMetadataSourceOptions"/> when the host starts, so an issuer, a kind or an address a
/// fetch would refuse stops the host rather than the first fetch.
/// </summary>
internal class ProviderMetadataSourceOptionsValidator
    : IValidateOptions<ProviderMetadataSourceOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, ProviderMetadataSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string>? failures = null;

        // The messages never hold the issuer or an address, which may carry a secret in its user information or query.
        if (!ProviderMetadataAddress.IsIssuer(options.Issuer, options.AllowLoopbackHttp))
        {
            (failures ??= []).Add(
                $"{nameof(ProviderMetadataSourceOptions)}.{nameof(ProviderMetadataSourceOptions.Issuer)} of the source "
                    + $"'{name}' must be an absolute https URL, or an http URL on a loopback host when {nameof(ProviderMetadataSourceOptions.AllowLoopbackHttp)} is set, without user information, query or fragment "
                    + $"({DiscoveryFailureCodes.AddressRefused})."
            );
        }

        if (!ProviderMetadataAddress.IsKind(options.Kind))
        {
            (failures ??= []).Add(
                $"{nameof(ProviderMetadataSourceOptions)}.{nameof(ProviderMetadataSourceOptions.Kind)} of the source "
                    + $"'{name}' must be one path segment of ASCII letters, digits, '-', '.' and '_'."
            );
        }

        if (
            options.MetadataAddress is not null
            && !DiscoveryAddress.TryParse(options.MetadataAddress, options.AllowLoopbackHttp, out _)
        )
        {
            (failures ??= []).Add(
                $"{nameof(ProviderMetadataSourceOptions)}.{nameof(ProviderMetadataSourceOptions.MetadataAddress)} of the "
                    + $"source '{name}' must be an absolute https URL, or an http URL on a loopback host when {nameof(ProviderMetadataSourceOptions.AllowLoopbackHttp)} is set, without user information or fragment "
                    + $"({DiscoveryFailureCodes.AddressRefused})."
            );
        }

        // A loopback address is one the floor admits only for the private network (ADR-1728 decision 3).
        if (options.AllowLoopbackHttp && !options.AllowPrivateNetwork)
        {
            (failures ??= []).Add(
                $"{nameof(ProviderMetadataSourceOptions)}.{nameof(ProviderMetadataSourceOptions.AllowLoopbackHttp)} of the "
                    + $"source '{name}' needs {nameof(ProviderMetadataSourceOptions.AllowPrivateNetwork)}."
            );
        }

        return failures is null
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }
}
