// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Options;

namespace NCode.Jose.Discovery.Tests.Options;

/// <summary>
/// Provides unit tests for the <see cref="DiscoveryOptionsValidator"/> class.
/// </summary>
public class DiscoveryOptionsValidatorTests
{
    private static DiscoveryOptionsValidator Validator { get; } = new();

    public static TheoryData<string, Action<DiscoveryOptions>> RefusedOptions { get; } =
        new()
        {
            { nameof(DiscoveryOptions.AttemptTimeout), o => o.AttemptTimeout = TimeSpan.Zero },
            {
                nameof(DiscoveryOptions.AttemptTimeout),
                o => o.AttemptTimeout = TimeSpan.FromSeconds(31)
            },
            { nameof(DiscoveryOptions.TotalTimeout), o => o.TotalTimeout = TimeSpan.FromHours(25) },
            { nameof(DiscoveryOptions.MaxRetryAttempts), o => o.MaxRetryAttempts = -1 },
            { nameof(DiscoveryOptions.MaxRetryAttempts), o => o.MaxRetryAttempts = 11 },
            { nameof(DiscoveryOptions.RetryDelay), o => o.RetryDelay = TimeSpan.FromSeconds(-1) },
            { nameof(DiscoveryOptions.MaxResponseSizeBytes), o => o.MaxResponseSizeBytes = 0 },
            { nameof(DiscoveryOptions.MinimumLifetime), o => o.MinimumLifetime = TimeSpan.Zero },
            {
                nameof(DiscoveryOptions.DefaultLifetime),
                o => o.DefaultLifetime = TimeSpan.FromMinutes(1)
            },
            {
                nameof(DiscoveryOptions.DefaultLifetime),
                o => o.DefaultLifetime = TimeSpan.FromHours(25)
            },
            { nameof(DiscoveryOptions.RefreshCooldown), o => o.RefreshCooldown = TimeSpan.Zero },
            {
                nameof(DiscoveryOptions.RefreshCooldown),
                o => o.RefreshCooldown = TimeSpan.FromMinutes(6)
            },
            {
                nameof(DiscoveryOptions.StaleLifetime),
                o => o.StaleLifetime = TimeSpan.FromSeconds(-1)
            },
        };

    public static TheoryData<string, Action<DiscoveryOptions>> AcceptedLimits { get; } =
        new()
        {
            {
                "AttemptTimeout at the shortest timeout",
                o => o.AttemptTimeout = DiscoveryOptionsValidator.ShortestTimeout
            },
            { "AttemptTimeout equal to TotalTimeout", o => o.AttemptTimeout = o.TotalTimeout },
            {
                "TotalTimeout at the longest period",
                o => o.TotalTimeout = DiscoveryOptionsValidator.LongestPeriod
            },
            { "MaxRetryAttempts at 10", o => o.MaxRetryAttempts = 10 },
            { "RetryDelay at zero", o => o.RetryDelay = TimeSpan.Zero },
            {
                "RetryDelay at the longest period",
                o => o.RetryDelay = DiscoveryOptionsValidator.LongestPeriod
            },
            { "MaxResponseSizeBytes at 1", o => o.MaxResponseSizeBytes = 1 },
            { "DefaultLifetime at the minimum", o => o.DefaultLifetime = o.MinimumLifetime },
            { "DefaultLifetime at the maximum", o => o.DefaultLifetime = o.MaximumLifetime },
            {
                "RefreshCooldown at the shortest cooldown",
                o => o.RefreshCooldown = DiscoveryOptionsValidator.ShortestCooldown
            },
            {
                "RefreshCooldown equal to MinimumLifetime",
                o => o.RefreshCooldown = o.MinimumLifetime
            },
        };

    #region Validate Tests

    [Fact]
    public void Validate_Defaults_Succeeds()
    {
        var result = Validator.Validate(null, new DiscoveryOptions());

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenRetriesAndStaleAreOff_Succeeds()
    {
        var options = new DiscoveryOptions { MaxRetryAttempts = 0, StaleLifetime = TimeSpan.Zero };

        var result = Validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Theory]
    [MemberData(nameof(RefusedOptions))]
    public void Validate_WhenAnOptionIsOutOfRange_FailsNamingTheProperty(
        string property,
        Action<DiscoveryOptions> configure
    )
    {
        var options = new DiscoveryOptions();
        configure(options);

        var result = Validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.NotNull(result.Failures);
        Assert.Contains(
            $"{nameof(DiscoveryOptions)}.{property} ",
            string.Join(' ', result.Failures)
        );
    }

    [Theory]
    [MemberData(nameof(AcceptedLimits))]
    public void Validate_WhenAnOptionIsAtItsLimit_Succeeds(
        string limit,
        Action<DiscoveryOptions> configure
    )
    {
        var options = new DiscoveryOptions();
        configure(options);

        var result = Validator.Validate(null, options);

        Assert.True(result.Succeeded, limit);
    }

    #endregion
}
