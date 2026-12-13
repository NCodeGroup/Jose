// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jose.DPoP;

/// <summary>
/// Validates <see cref="DPoPNonceOptions"/> when the host starts, so a rotation period that would never rotate or that
/// refuses every nonce stops the host rather than a later request.
/// </summary>
// See ADR-1631 decision 4.
internal class DPoPNonceOptionsValidator : IValidateOptions<DPoPNonceOptions>
{
    /// <summary>
    /// Gets the longest rotation period the options may set.
    /// </summary>
    private static TimeSpan MaxRotationPeriod { get; } = TimeSpan.FromHours(1);

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, DPoPNonceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var rotationPeriod = options.RotationPeriod;
        if (rotationPeriod <= TimeSpan.Zero || rotationPeriod > MaxRotationPeriod)
            return ValidateOptionsResult.Fail(
                $"{nameof(DPoPNonceOptions)}.{nameof(DPoPNonceOptions.RotationPeriod)} must be more than zero and at most {MaxRotationPeriod}; it is {rotationPeriod}."
            );

        return ValidateOptionsResult.Success;
    }
}
