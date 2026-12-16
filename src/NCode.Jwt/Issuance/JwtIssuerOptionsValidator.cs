// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jwt.Issuance;

/// <summary>
/// Validates <see cref="JwtIssuerOptions"/> when the host starts, so a default token lifetime that would issue tokens
/// that expire as they are issued stops the host rather than a later issuance.
/// </summary>
// See ADR-1690 decision 6.
internal sealed class JwtIssuerOptionsValidator : IValidateOptions<JwtIssuerOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, JwtIssuerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var defaultTokenLifetime = options.DefaultTokenLifetime;
        if (defaultTokenLifetime <= TimeSpan.Zero)
            return ValidateOptionsResult.Fail(
                $"{nameof(JwtIssuerOptions)}.{nameof(JwtIssuerOptions.DefaultTokenLifetime)} must be positive; it is {defaultTokenLifetime}."
            );

        return ValidateOptionsResult.Success;
    }
}
