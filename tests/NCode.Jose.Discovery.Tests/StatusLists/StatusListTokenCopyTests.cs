// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Caching;
using NCode.Jose.Discovery.StatusLists;
using NCode.Jose.Discovery.Transport;
using NCode.Jose.StatusLists;

namespace NCode.Jose.Discovery.Tests.StatusLists;

/// <summary>
/// Provides unit tests for the <see cref="StatusListTokenCopy"/> class.
/// </summary>
public class StatusListTokenCopyTests
{
    /// <summary>
    /// The instant the tests fetch the token.
    /// </summary>
    private static DateTimeOffset Now { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// The lifetime the answer's HTTP headers state in the tests.
    /// </summary>
    private static TimeSpan HttpLifetime { get; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Creates the cached copy of a JWT status list token with the given payload, fetched at the test instant.
    /// </summary>
    /// <param name="payloadJson">The JSON of the token's payload.</param>
    /// <param name="options">The options that bound the copy, or <see langword="null"/> for the defaults.</param>
    /// <param name="etag">The entity tag of the answer, or <see langword="null"/> for none.</param>
    /// <returns>The cached copy.</returns>
    private static CachedDocument<ReadOnlyMemory<byte>> Create(
        string payloadJson,
        StatusListTokenResolverOptions? options = null,
        string? etag = null
    )
    {
        var token = StatusListTestTokens.Jwt(payloadJson);
        var fetched = new FetchedContent<ReadOnlyMemory<byte>>(false, token, HttpLifetime, etag);
        return StatusListTokenCopy.Create(
            fetched,
            StatusListToken.JwtMediaType,
            Now,
            options ?? new StatusListTokenResolverOptions()
        );
    }

    /// <summary>
    /// Gets the numeric date, as text, of an instant the given time after the test instant.
    /// </summary>
    /// <param name="fromNow">The time after the test instant.</param>
    /// <returns>The numeric date, in whole seconds, as text.</returns>
    private static string Exp(TimeSpan fromNow) =>
        Now.Add(fromNow)
            .ToUnixTimeSeconds()
            .ToString(System.Globalization.CultureInfo.InvariantCulture);

    #region Create Tests

    [Fact]
    public void Create_WhenTheTokenStatesATtl_ExpiresAfterIt()
    {
        var cached = Create($$"""{"exp":{{Exp(TimeSpan.FromDays(1))}},"ttl":300}""");

        Assert.Equal(Now.AddMinutes(5), cached.ExpiresAt);
        Assert.Equal(cached.ExpiresAt, cached.StaleUntil);
    }

    [Fact]
    public void Create_WhenTheAnswerHasAnETag_KeepsIt()
    {
        var cached = Create("""{"ttl":300}""", etag: "\"v1\"");

        Assert.Equal("\"v1\"", cached.ETag);
    }

    [Theory]
    [InlineData(10, 60)]
    [InlineData(59, 60)]
    [InlineData(60, 60)]
    [InlineData(3600, 3600)]
    [InlineData(3601, 3600)]
    [InlineData(7200, 3600)]
    public void Create_WhenTheTtlIsAtOrPastABound_HoldsItBetweenThem(
        int ttlSeconds,
        int expectedSeconds
    )
    {
        var cached = Create($$"""{"ttl":{{ttlSeconds}}}""");

        Assert.Equal(Now.AddSeconds(expectedSeconds), cached.ExpiresAt);
    }

    [Fact]
    public void Create_WhenTheTokenHasOnlyAnExp_ExpiresAtThatTime()
    {
        var cached = Create($$"""{"exp":{{Exp(TimeSpan.FromMinutes(20))}}}""");

        Assert.Equal(Now.AddMinutes(20), cached.ExpiresAt);
    }

    [Fact]
    public void Create_WhenTheExpIsNearerThanTheTtl_NeverPassesTheExp()
    {
        var cached = Create($$"""{"exp":{{Exp(TimeSpan.FromSeconds(30))}},"ttl":300}""");

        Assert.Equal(Now.AddSeconds(30), cached.ExpiresAt);
        Assert.Equal(Now.AddSeconds(30), cached.StaleUntil);
    }

    [Fact]
    public void Create_WhenTheTokenHasNeitherClaim_UsesTheHttpLifetime()
    {
        var cached = Create("""{"sub":"x"}""");

        Assert.Equal(Now + HttpLifetime, cached.ExpiresAt);
    }

    [Fact]
    public void Create_WhenTheClaimsAreUnreadable_UsesTheMinimumLifetime()
    {
        var cached = Create("""{"ttl":"300"}""");

        Assert.Equal(Now.AddMinutes(1), cached.ExpiresAt);
    }

    [Fact]
    public void Create_WhenAStaleLifetimeIsSet_ServesPastTheTtlButNotPastTheExp()
    {
        var options = new StatusListTokenResolverOptions { StaleLifetime = TimeSpan.FromHours(1) };

        var cached = Create($$"""{"exp":{{Exp(TimeSpan.FromMinutes(90))}},"ttl":3600}""", options);

        Assert.Equal(Now.AddHours(1), cached.ExpiresAt);
        Assert.Equal(Now.AddMinutes(90), cached.StaleUntil);
    }

    #endregion
}
