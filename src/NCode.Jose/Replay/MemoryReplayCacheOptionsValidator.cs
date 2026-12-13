// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jose.Replay;

/// <summary>
/// Validates <see cref="MemoryReplayCacheOptions"/> when the host starts, so a bound that would refuse every token stops
/// the host rather than a later validation.
/// </summary>
internal class MemoryReplayCacheOptionsValidator : IValidateOptions<MemoryReplayCacheOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, MemoryReplayCacheOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var maxEntries = options.MaxEntries;
        if (maxEntries < 1)
            return ValidateOptionsResult.Fail(
                $"{nameof(MemoryReplayCacheOptions)}.{nameof(MemoryReplayCacheOptions.MaxEntries)} must be at least 1; it is {maxEntries}."
            );

        return ValidateOptionsResult.Success;
    }
}
