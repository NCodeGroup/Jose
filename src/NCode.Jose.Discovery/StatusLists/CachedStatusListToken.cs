// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Caching;

namespace NCode.Jose.Discovery.StatusLists;

/// <summary>
/// Holds the bytes of a fetched status list token with the times that bound how long they answer. The bytes are never
/// a verified token: every read verifies them again under the caller's parameters.
/// </summary>
/// <param name="Content">The token as received.</param>
/// <param name="ExpiresAt">The instant the copy stops being fresh, never past the token's <c>exp</c>.</param>
/// <param name="StaleUntil">The instant after which the copy answers no more, never past the token's <c>exp</c>.</param>
/// <param name="ETag">The entity tag of the copy, or <see langword="null"/> when the server sent none.</param>
// See ADR-1676 decisions 4 and 6.
internal sealed record CachedStatusListToken(
    ReadOnlyMemory<byte> Content,
    DateTimeOffset ExpiresAt,
    DateTimeOffset StaleUntil,
    string? ETag
)
{
    /// <summary>
    /// Creates the copy of a token fetched at an instant: fresh for its <c>ttl</c>, else until its <c>exp</c>, else for
    /// the HTTP lifetime, held between the minimum and the maximum lifetime and never past its <c>exp</c>.
    /// </summary>
    /// <param name="content">The token as received.</param>
    /// <param name="mediaType">The media type of the token.</param>
    /// <param name="etag">The entity tag of the answer, or <see langword="null"/> for none.</param>
    /// <param name="httpLifetime">The lifetime the answer's HTTP headers state, already bounded.</param>
    /// <param name="now">The instant of the fetch.</param>
    /// <param name="options">The bounds of the lifetime.</param>
    /// <returns>The copy.</returns>
    public static CachedStatusListToken Create(
        ReadOnlyMemory<byte> content,
        string mediaType,
        string? etag,
        TimeSpan httpLifetime,
        DateTimeOffset now,
        StatusListTokenResolverOptions options
    )
    {
        var lifetime = options.MinimumLifetime;
        DateTimeOffset? exp = null;
        if (StatusListCacheHints.TryRead(content.Span, mediaType, out var hints))
        {
            exp = hints.ExpiresAt;
            var untilExp = hints.ExpiresAt - now;
            var stated = hints.TimeToLive ?? untilExp ?? httpLifetime;
            lifetime = Bound(stated, options.MinimumLifetime, options.MaximumLifetime);
        }

        var expiresAt = ExpiryTime.Add(now, lifetime);
        var staleUntil = ExpiryTime.Add(expiresAt, options.StaleLifetime);
        if (exp is { } expiry)
        {
            expiresAt = expiresAt > expiry ? expiry : expiresAt;
            staleUntil = staleUntil > expiry ? expiry : staleUntil;
        }

        return new CachedStatusListToken(content, expiresAt, staleUntil, etag);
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
