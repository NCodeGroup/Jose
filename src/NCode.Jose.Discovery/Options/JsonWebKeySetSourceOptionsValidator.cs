// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.Options;

/// <summary>
/// Validates <see cref="JsonWebKeySetSourceOptions"/> when the host starts, so an address a fetch would refuse stops the
/// host rather than the first fetch.
/// </summary>
internal class JsonWebKeySetSourceOptionsValidator : IValidateOptions<JsonWebKeySetSourceOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, JsonWebKeySetSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (DiscoveryAddress.TryParse(options.Address, out _))
        {
            return ValidateOptionsResult.Success;
        }

        // The message never holds the address, which may carry a secret in its user information or query.
        return ValidateOptionsResult.Fail(
            $"{nameof(JsonWebKeySetSourceOptions)}.{nameof(JsonWebKeySetSourceOptions.Address)} of the source '{name}' "
                + "must be an absolute https URL without user information or fragment "
                + $"({DiscoveryFailureCodes.AddressRefused})."
        );
    }
}
