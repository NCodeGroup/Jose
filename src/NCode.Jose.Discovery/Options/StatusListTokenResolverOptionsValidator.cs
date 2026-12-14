// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jose.Discovery.Options;

/// <summary>
/// Validates <see cref="StatusListTokenResolverOptions"/> when the host starts, so a bound that would break the fetch
/// or the cache stops the host rather than a later fetch.
/// </summary>
// See ADR-1676.
internal class StatusListTokenResolverOptionsValidator
    : IValidateOptions<StatusListTokenResolverOptions>
{
    /// <summary>
    /// The most redirects the options accept.
    /// </summary>
    public const int MostRedirects = 10;

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, StatusListTokenResolverOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string> failures = [];

        // The options are configured in code, so a failure names the property and the value it refuses.
        CheckAtLeastOne(
            failures,
            nameof(StatusListTokenResolverOptions.MaxResponseSizeBytes),
            options.MaxResponseSizeBytes
        );
        CheckAtLeastOne(
            failures,
            nameof(StatusListTokenResolverOptions.MaxCachedTokens),
            options.MaxCachedTokens
        );

        if (options.MaxRedirects is < 0 or > MostRedirects)
        {
            failures.Add(
                $"{nameof(StatusListTokenResolverOptions)}.{nameof(StatusListTokenResolverOptions.MaxRedirects)} must be between 0 and {MostRedirects}; "
                    + $"it is {options.MaxRedirects}."
            );
        }

        if (options.MinimumLifetime <= TimeSpan.Zero)
        {
            failures.Add(
                $"{nameof(StatusListTokenResolverOptions)}.{nameof(StatusListTokenResolverOptions.MinimumLifetime)} must be greater than zero; "
                    + $"it is {options.MinimumLifetime}."
            );
        }

        if (options.MaximumLifetime < options.MinimumLifetime)
        {
            failures.Add(
                $"{nameof(StatusListTokenResolverOptions)}.{nameof(StatusListTokenResolverOptions.MaximumLifetime)} must not be less than "
                    + $"{nameof(StatusListTokenResolverOptions.MinimumLifetime)} ({options.MinimumLifetime}); it is {options.MaximumLifetime}."
            );
        }

        if (
            options.RefreshCooldown <= TimeSpan.Zero
            || options.RefreshCooldown > options.MinimumLifetime
        )
        {
            failures.Add(
                $"{nameof(StatusListTokenResolverOptions)}.{nameof(StatusListTokenResolverOptions.RefreshCooldown)} must be greater than zero and not exceed "
                    + $"{nameof(StatusListTokenResolverOptions.MinimumLifetime)} ({options.MinimumLifetime}); it is {options.RefreshCooldown}."
            );
        }

        if (options.StaleLifetime < TimeSpan.Zero)
        {
            failures.Add(
                $"{nameof(StatusListTokenResolverOptions)}.{nameof(StatusListTokenResolverOptions.StaleLifetime)} must not be negative; "
                    + $"it is {options.StaleLifetime}."
            );
        }

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Adds a failure when a count is below one.
    /// </summary>
    /// <param name="failures">The failures to add to.</param>
    /// <param name="property">The name of the option that holds the count.</param>
    /// <param name="value">The count to check.</param>
    private static void CheckAtLeastOne(List<string> failures, string property, int value)
    {
        if (value < 1)
        {
            failures.Add(
                $"{nameof(StatusListTokenResolverOptions)}.{property} must be at least 1; it is {value}."
            );
        }
    }
}
