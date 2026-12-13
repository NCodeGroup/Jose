// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Caching;

/// <summary>
/// Computes how long a fetched document stays fresh.
/// </summary>
internal static class DocumentLifetime
{
    /// <summary>
    /// The name of the <c>Cache-Control</c> response header.
    /// </summary>
    private const string CacheControlHeader = "Cache-Control";

    /// <summary>
    /// The name of the <c>Age</c> response header.
    /// </summary>
    private const string AgeHeader = "Age";

    /// <summary>
    /// Computes the lifetime of a response's document, held between the minimum and the maximum lifetime.
    /// </summary>
    /// <param name="response">The response that carried the document.</param>
    /// <param name="options">The discovery options that hold the default, minimum and maximum lifetimes.</param>
    /// <returns>The bounded lifetime.</returns>
    public static TimeSpan Compute(HttpResponseMessage response, DiscoveryOptions options)
    {
        var lifetime = Read(response, options);

        if (lifetime < options.MinimumLifetime)
        {
            return options.MinimumLifetime;
        }

        if (lifetime > options.MaximumLifetime)
        {
            return options.MaximumLifetime;
        }

        return lifetime;
    }

    /// <summary>
    /// Reads the lifetime the response states, or the default lifetime when it states none.
    /// </summary>
    /// <param name="response">The response whose headers state the lifetime.</param>
    /// <param name="options">The discovery options that hold the default and the minimum lifetime.</param>
    /// <returns>The lifetime before the bounds apply.</returns>
    private static TimeSpan Read(HttpResponseMessage response, DiscoveryOptions options)
    {
        var cacheControl = response.Headers.CacheControl;
        var cacheControlIsMalformed =
            cacheControl is null && response.Headers.Contains(CacheControlHeader);
        var ageIsMalformed = response.Headers.Age is null && response.Headers.Contains(AgeHeader);

        // A header that is present but doesn't parse reads as null, and must not read as a header that wasn't sent.
        if (cacheControlIsMalformed || ageIsMalformed)
        {
            return options.MinimumLifetime;
        }

        if (cacheControl is { NoCache: true } or { NoStore: true })
        {
            return options.MinimumLifetime;
        }

        if (cacheControl?.MaxAge is { } maxAge)
        {
            var age = response.Headers.Age ?? TimeSpan.Zero;
            return maxAge - age;
        }

        var expires = response.Content.Headers.Expires;
        var date = response.Headers.Date;
        if (expires is { } expiresValue && date is { } dateValue)
        {
            return expiresValue - dateValue;
        }

        return options.DefaultLifetime;
    }
}
