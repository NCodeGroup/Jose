// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Caching;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.StatusLists;

/// <summary>
/// Creates the cached copy of a fetched status list token, whose times come from the token's <c>ttl</c> and
/// <c>exp</c>. The bytes are never a verified token: every read verifies them again under the caller's parameters.
/// </summary>
// See ADR-1676 decisions 4 and 6.
internal static class StatusListTokenCopy
{
    /// <summary>
    /// Creates the copy of a token fetched at an instant: fresh for its <c>ttl</c>, else until its <c>exp</c>, else for
    /// the HTTP lifetime, held between the minimum and the maximum lifetime and never past its <c>exp</c>.
    /// </summary>
    /// <param name="fetched">The answer of the fetch: the token as received, the lifetime its HTTP headers state,
    /// already bounded, and its entity tag.</param>
    /// <param name="mediaType">The media type of the token.</param>
    /// <param name="now">The instant of the fetch.</param>
    /// <param name="options">The bounds of the lifetime.</param>
    /// <returns>The copy.</returns>
    public static CachedDocument<ReadOnlyMemory<byte>> Create(
        FetchedContent<ReadOnlyMemory<byte>> fetched,
        string mediaType,
        DateTimeOffset now,
        StatusListTokenResolverOptions options
    )
    {
        var content = fetched.Content;
        var lifetime = options.MinimumLifetime;
        DateTimeOffset? exp = null;
        if (StatusListCacheHints.TryRead(content, mediaType, out var hints))
        {
            exp = hints.ExpiresAt;
            var untilExp = hints.ExpiresAt - now;
            var stated = hints.TimeToLive ?? untilExp ?? fetched.Lifetime;
            lifetime = Bound(stated, options.MinimumLifetime, options.MaximumLifetime);
        }

        var expiresAt = SaturatingTime.Add(now, lifetime);
        var staleUntil = SaturatingTime.Add(expiresAt, options.StaleLifetime);
        if (exp is { } expiry)
        {
            expiresAt = expiresAt > expiry ? expiry : expiresAt;
            staleUntil = staleUntil > expiry ? expiry : staleUntil;
        }

        return new CachedDocument<ReadOnlyMemory<byte>>(
            content,
            expiresAt,
            staleUntil,
            fetched.ETag
        );
    }

    /// <summary>
    /// Raises a lifetime to the minimum and cuts it to the maximum.
    /// </summary>
    /// <param name="stated">The lifetime the token states.</param>
    /// <param name="minimum">The shortest lifetime allowed.</param>
    /// <param name="maximum">The longest lifetime allowed.</param>
    /// <returns>The bounded lifetime.</returns>
    private static TimeSpan Bound(TimeSpan stated, TimeSpan minimum, TimeSpan maximum)
    {
        if (stated < minimum)
        {
            return minimum;
        }

        return stated > maximum ? maximum : stated;
    }
}
