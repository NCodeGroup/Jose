// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using NCode.Jose.Discovery.Caching;

namespace NCode.Jose.Discovery.Tests.Caching;

/// <summary>
/// Provides unit tests for the <see cref="DocumentLifetime"/> class.
/// </summary>
public class DocumentLifetimeTests
{
    private static HttpResponseMessage CreateResponse()
    {
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([]) };
    }

    #region Compute Tests

    [Theory]
    [InlineData("max-age=3600", 60)]
    [InlineData("max-age=86400, private", 1440)]
    [InlineData("public, s-maxage=60, max-age=7200, must-revalidate", 120)]
    [InlineData("max-age=604800", 1440)]
    [InlineData("max-age=60", 5)]
    [InlineData("max-age=0", 5)]
    [InlineData("no-store", 5)]
    [InlineData("no-cache, max-age=3600", 5)]
    [InlineData("s-maxage=7200", 60)]
    [InlineData(null, 60)]
    public void Compute_WhenGivenACacheControl_ReturnsItsBoundedLifetime(
        string? cacheControl,
        int expectedMinutes
    )
    {
        using var response = CreateResponse();
        if (cacheControl is not null)
        {
            response.Headers.CacheControl = CacheControlHeaderValue.Parse(cacheControl);
        }

        var result = DocumentLifetime.Compute(response, new DiscoveryOptions());

        Assert.Equal(TimeSpan.FromMinutes(expectedMinutes), result);
    }

    [Fact]
    public void Compute_WhenAnAgeIsGiven_SubtractsItFromTheMaxAge()
    {
        using var response = CreateResponse();
        response.Headers.CacheControl = CacheControlHeaderValue.Parse("max-age=3600");
        response.Headers.Age = TimeSpan.FromMinutes(20);

        var result = DocumentLifetime.Compute(response, new DiscoveryOptions());

        Assert.Equal(TimeSpan.FromMinutes(40), result);
    }

    [Fact]
    public void Compute_WhenOnlyExpiresAndDateAreGiven_ReturnsTheirDifference()
    {
        var date = new DateTimeOffset(2026, 12, 12, 10, 0, 0, TimeSpan.Zero);
        using var response = CreateResponse();
        response.Headers.Date = date;
        response.Content.Headers.Expires = date.AddHours(2);

        var result = DocumentLifetime.Compute(response, new DiscoveryOptions());

        Assert.Equal(TimeSpan.FromHours(2), result);
    }

    [Fact]
    public void Compute_WhenExpiresIsGivenWithoutDate_ReturnsTheDefaultLifetime()
    {
        using var response = CreateResponse();
        response.Content.Headers.Expires = new DateTimeOffset(
            2026,
            12,
            12,
            12,
            0,
            0,
            TimeSpan.Zero
        );

        var result = DocumentLifetime.Compute(response, new DiscoveryOptions());

        Assert.Equal(TimeSpan.FromHours(1), result);
    }

    [Theory]
    [InlineData("max-age=abc")]
    [InlineData("no-store, max-age=abc")]
    [InlineData("max-age=-5")]
    public void Compute_WhenTheCacheControlIsMalformed_ReturnsTheMinimumLifetime(string value)
    {
        using var response = CreateResponse();
        response.Headers.TryAddWithoutValidation("Cache-Control", value);

        var result = DocumentLifetime.Compute(response, new DiscoveryOptions());

        Assert.Equal(TimeSpan.FromMinutes(5), result);
    }

    [Fact]
    public void Compute_WhenTheAgeIsMalformed_ReturnsTheMinimumLifetime()
    {
        using var response = CreateResponse();
        response.Headers.CacheControl = CacheControlHeaderValue.Parse("max-age=3600");
        response.Headers.TryAddWithoutValidation("Age", "abc");

        var result = DocumentLifetime.Compute(response, new DiscoveryOptions());

        Assert.Equal(TimeSpan.FromMinutes(5), result);
    }

    [Fact]
    public void Compute_WhenTheExpiresIsMalformed_ReturnsTheMinimumLifetime()
    {
        using var response = CreateResponse();
        response.Headers.Date = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
        response.Content.Headers.TryAddWithoutValidation("Expires", "0");

        var result = DocumentLifetime.Compute(response, new DiscoveryOptions());

        Assert.Equal(TimeSpan.FromMinutes(5), result);
    }

    #endregion
}
