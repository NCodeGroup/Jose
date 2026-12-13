// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jose.Discovery.Options;

/// <summary>
/// Validates <see cref="DiscoveryOptions"/> when the host starts, so a bound that would break the transport pipeline or
/// the cache stops the host rather than a later fetch.
/// </summary>
internal class DiscoveryOptionsValidator : IValidateOptions<DiscoveryOptions>
{
    /// <summary>
    /// Gets the shortest timeout the transport pipeline accepts.
    /// </summary>
    public static TimeSpan ShortestTimeout { get; } = TimeSpan.FromMilliseconds(10);

    /// <summary>
    /// Gets the longest timeout or retry delay the options accept. The lifetimes have no such bound.
    /// </summary>
    public static TimeSpan LongestPeriod { get; } = TimeSpan.FromHours(24);

    /// <summary>
    /// Gets the shortest refresh cooldown the options accept.
    /// </summary>
    public static TimeSpan ShortestCooldown { get; } = TimeSpan.FromTicks(1);

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, DiscoveryOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string> failures = [];

        // The options are configured in code, by the AddDiscoveryLibrary callback, so a failure names the property and
        // the value it refuses rather than a configuration key.
        CheckRange(
            failures,
            nameof(DiscoveryOptions.AttemptTimeout),
            options.AttemptTimeout,
            ShortestTimeout,
            LongestPeriod
        );
        CheckRange(
            failures,
            nameof(DiscoveryOptions.TotalTimeout),
            options.TotalTimeout,
            ShortestTimeout,
            LongestPeriod
        );

        if (options.AttemptTimeout > options.TotalTimeout)
        {
            failures.Add(
                $"{nameof(DiscoveryOptions)}.{nameof(DiscoveryOptions.AttemptTimeout)} must not exceed "
                    + $"{nameof(DiscoveryOptions.TotalTimeout)} ({options.TotalTimeout}); it is {options.AttemptTimeout}."
            );
        }

        if (options.MaxRetryAttempts is < 0 or > 10)
        {
            failures.Add(
                $"{nameof(DiscoveryOptions)}.{nameof(DiscoveryOptions.MaxRetryAttempts)} must be between 0 and 10; "
                    + $"it is {options.MaxRetryAttempts}."
            );
        }

        CheckRange(
            failures,
            nameof(DiscoveryOptions.RetryDelay),
            options.RetryDelay,
            TimeSpan.Zero,
            LongestPeriod
        );

        if (options.MaxResponseSizeBytes < 1)
        {
            failures.Add(
                $"{nameof(DiscoveryOptions)}.{nameof(DiscoveryOptions.MaxResponseSizeBytes)} must be at least 1; "
                    + $"it is {options.MaxResponseSizeBytes}."
            );
        }

        if (options.MinimumLifetime <= TimeSpan.Zero)
        {
            failures.Add(
                $"{nameof(DiscoveryOptions)}.{nameof(DiscoveryOptions.MinimumLifetime)} must be greater than zero; "
                    + $"it is {options.MinimumLifetime}."
            );
        }

        CheckRange(
            failures,
            nameof(DiscoveryOptions.DefaultLifetime),
            options.DefaultLifetime,
            options.MinimumLifetime,
            options.MaximumLifetime
        );
        CheckRange(
            failures,
            nameof(DiscoveryOptions.RefreshCooldown),
            options.RefreshCooldown,
            ShortestCooldown,
            options.MinimumLifetime
        );

        if (options.StaleLifetime < TimeSpan.Zero)
        {
            failures.Add(
                $"{nameof(DiscoveryOptions)}.{nameof(DiscoveryOptions.StaleLifetime)} must not be negative; "
                    + $"it is {options.StaleLifetime}."
            );
        }

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Adds a failure when a period is outside its inclusive range.
    /// </summary>
    /// <param name="failures">The failures to add to.</param>
    /// <param name="property">The name of the option that holds the period.</param>
    /// <param name="value">The period to check.</param>
    /// <param name="minimum">The shortest period allowed.</param>
    /// <param name="maximum">The longest period allowed.</param>
    private static void CheckRange(
        List<string> failures,
        string property,
        TimeSpan value,
        TimeSpan minimum,
        TimeSpan maximum
    )
    {
        if (value < minimum || value > maximum)
        {
            failures.Add(
                $"{nameof(DiscoveryOptions)}.{property} must be between {minimum} and {maximum}; it is {value}."
            );
        }
    }
}
