// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Caching;

/// <summary>
/// Computes how long a fetched document stays fresh.
/// </summary>
internal static class DocumentLifetime
{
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
    private static TimeSpan Read(HttpResponseMessage response, DiscoveryOptions options)
    {
        var cacheControl = response.Headers.CacheControl;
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
