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

        List<string>? failures = null;

        // The messages never hold the address, which may carry a secret in its user information or query.
        if (!DiscoveryAddress.TryParse(options.Address, options.AllowLoopbackHttp, out _))
        {
            (failures ??= []).Add(
                $"{nameof(JsonWebKeySetSourceOptions)}.{nameof(JsonWebKeySetSourceOptions.Address)} of the source '{name}' "
                    + $"must be an absolute https URL, or an http URL on a loopback host when {nameof(JsonWebKeySetSourceOptions.AllowLoopbackHttp)} is set, without user information or fragment "
                    + $"({DiscoveryFailureCodes.AddressRefused})."
            );
        }

        // A loopback address is one the floor admits only for the private network (ADR-1728 decision 3).
        if (options.AllowLoopbackHttp && !options.AllowPrivateNetwork)
        {
            (failures ??= []).Add(
                $"{nameof(JsonWebKeySetSourceOptions)}.{nameof(JsonWebKeySetSourceOptions.AllowLoopbackHttp)} of the "
                    + $"source '{name}' needs {nameof(JsonWebKeySetSourceOptions.AllowPrivateNetwork)}."
            );
        }

        return failures is null
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }
}
