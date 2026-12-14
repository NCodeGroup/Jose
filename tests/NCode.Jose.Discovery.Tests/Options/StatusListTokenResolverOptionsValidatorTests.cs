// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Options;

namespace NCode.Jose.Discovery.Tests.Options;

/// <summary>
/// Provides unit tests for the <see cref="StatusListTokenResolverOptionsValidator"/> class.
/// </summary>
public class StatusListTokenResolverOptionsValidatorTests
{
    /// <summary>
    /// The validator under test.
    /// </summary>
    private static StatusListTokenResolverOptionsValidator Validator { get; } = new();

    /// <summary>
    /// The options the validator refuses, each with the callback that sets it.
    /// </summary>
    public static TheoryData<
        string,
        Action<StatusListTokenResolverOptions>
    > RefusedOptions { get; } =
        new()
        {
            {
                nameof(StatusListTokenResolverOptions.MaxResponseSizeBytes),
                o => o.MaxResponseSizeBytes = 0
            },
            { nameof(StatusListTokenResolverOptions.MaxCachedTokens), o => o.MaxCachedTokens = 0 },
            { nameof(StatusListTokenResolverOptions.MaxRedirects), o => o.MaxRedirects = -1 },
            { nameof(StatusListTokenResolverOptions.MaxRedirects), o => o.MaxRedirects = 11 },
            {
                nameof(StatusListTokenResolverOptions.MinimumLifetime),
                o => o.MinimumLifetime = TimeSpan.Zero
            },
            {
                nameof(StatusListTokenResolverOptions.MaximumLifetime),
                o => o.MaximumLifetime = TimeSpan.FromSeconds(59)
            },
            {
                nameof(StatusListTokenResolverOptions.RefreshCooldown),
                o => o.RefreshCooldown = TimeSpan.Zero
            },
            {
                nameof(StatusListTokenResolverOptions.RefreshCooldown),
                o => o.RefreshCooldown = TimeSpan.FromSeconds(61)
            },
            {
                nameof(StatusListTokenResolverOptions.StaleLifetime),
                o => o.StaleLifetime = TimeSpan.FromSeconds(-1)
            },
        };

    /// <summary>
    /// The options at the limit the validator still accepts, each with the callback that sets it.
    /// </summary>
    public static TheoryData<
        string,
        Action<StatusListTokenResolverOptions>
    > AcceptedLimits { get; } =
        new()
        {
            { "MaxResponseSizeBytes at 1", o => o.MaxResponseSizeBytes = 1 },
            { "MaxCachedTokens at 1", o => o.MaxCachedTokens = 1 },
            { "MaxRedirects at 0", o => o.MaxRedirects = 0 },
            {
                "MaxRedirects at the most",
                o => o.MaxRedirects = StatusListTokenResolverOptionsValidator.MostRedirects
            },
            { "MaximumLifetime at the minimum", o => o.MaximumLifetime = o.MinimumLifetime },
            {
                "RefreshCooldown at the minimum lifetime",
                o => o.RefreshCooldown = o.MinimumLifetime
            },
            { "RefreshCooldown at one tick", o => o.RefreshCooldown = TimeSpan.FromTicks(1) },
            { "StaleLifetime at zero", o => o.StaleLifetime = TimeSpan.Zero },
        };

    #region Validate Tests

    [Fact]
    public void Validate_Defaults_SucceedsWithTheDocumentedValues()
    {
        var options = new StatusListTokenResolverOptions();

        var result = Validator.Validate(null, options);

        Assert.True(result.Succeeded);
        Assert.Equal(2_097_152, options.MaxResponseSizeBytes);
        Assert.Equal(3, options.MaxRedirects);
        Assert.Equal(TimeSpan.FromMinutes(1), options.MinimumLifetime);
        Assert.Equal(TimeSpan.FromHours(1), options.MaximumLifetime);
        Assert.Equal(TimeSpan.FromSeconds(30), options.RefreshCooldown);
        Assert.Equal(TimeSpan.Zero, options.StaleLifetime);
        Assert.Equal(1024, options.MaxCachedTokens);
    }

    [Theory]
    [MemberData(nameof(RefusedOptions))]
    public void Validate_WhenAnOptionIsOutOfRange_FailsNamingTheProperty(
        string property,
        Action<StatusListTokenResolverOptions> configure
    )
    {
        var options = new StatusListTokenResolverOptions();
        configure(options);

        var result = Validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.NotNull(result.Failures);
        Assert.Contains(
            $"{nameof(StatusListTokenResolverOptions)}.{property} ",
            string.Join(' ', result.Failures)
        );
    }

    [Theory]
    [MemberData(nameof(AcceptedLimits))]
    public void Validate_WhenAnOptionIsAtItsLimit_Succeeds(
        string limit,
        Action<StatusListTokenResolverOptions> configure
    )
    {
        var options = new StatusListTokenResolverOptions();
        configure(options);

        var result = Validator.Validate(null, options);

        Assert.True(result.Succeeded, limit);
    }

    [Fact]
    public void Validate_WhenTheOptionsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() => Validator.Validate(null, null!));

        Assert.Equal("options", exception.ParamName);
    }

    #endregion
}
