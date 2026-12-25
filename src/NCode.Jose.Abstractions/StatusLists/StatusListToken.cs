// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.StatusLists;

/// <summary>
/// Represents a status list token that has been read, whichever format it came in: its claims and its list
/// (draft-ietf-oauth-status-list-21 §5 and §6.3).
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
[PublicAPI]
[Experimental("NCJEXP0002")]
public sealed class StatusListToken
{
    /// <summary>
    /// The media type of a status list token in JWT form (draft 21 §5.1 and §14.1).
    /// </summary>
    public const string JwtMediaType = "application/statuslist+jwt";

    /// <summary>
    /// The media type of a status list token in CWT form (draft 21 §5.2 and §14.1).
    /// </summary>
    public const string CwtMediaType = "application/statuslist+cwt";

    /// <summary>
    /// The most whole seconds a <see cref="TimeSpan"/> holds: the largest <c>ttl</c> a read returns.
    /// </summary>
    private const long MaxTimeToLiveSeconds = long.MaxValue / TimeSpan.TicksPerSecond;

    /// <summary>
    /// Determines whether a time to live can be written as the <c>ttl</c> claim of a status list token: a positive,
    /// whole number of seconds (draft-ietf-oauth-status-list-21 §5.1 and §5.2).
    /// </summary>
    /// <param name="timeToLive">The time to live to check.</param>
    /// <returns><see langword="true"/> when <paramref name="timeToLive"/> is positive and a whole number of seconds;
    /// otherwise, <see langword="false"/>.</returns>
    // See ADR-1650 decision 6.
    public static bool IsValidTimeToLive(TimeSpan timeToLive) =>
        timeToLive > TimeSpan.Zero && timeToLive.Ticks % TimeSpan.TicksPerSecond == 0;

    /// <summary>
    /// Converts the seconds of a status list token's <c>ttl</c> claim to a time to live, refusing a number of seconds
    /// that isn't positive or that a <see cref="TimeSpan"/> can't hold.
    /// </summary>
    /// <param name="seconds">The seconds of the <c>ttl</c> claim.</param>
    /// <param name="timeToLive">When this method returns <see langword="true"/>, the time to live; otherwise,
    /// <see cref="TimeSpan.Zero"/>.</param>
    /// <returns><see langword="true"/> when <paramref name="seconds"/> is positive and a <see cref="TimeSpan"/> can
    /// hold it; otherwise, <see langword="false"/>.</returns>
    // See ADR-1650 decision 7.
    public static bool TryGetTimeToLive(long seconds, out TimeSpan timeToLive)
    {
        if (seconds <= 0 || seconds > MaxTimeToLiveSeconds)
        {
            timeToLive = TimeSpan.Zero;
            return false;
        }

        timeToLive = TimeSpan.FromSeconds(seconds);
        return true;
    }

    /// <summary>
    /// Gets the issuer of the token: its <c>iss</c> claim.
    /// </summary>
    public required string Issuer { get; init; }

    /// <summary>
    /// Gets the URI of the list: the <c>sub</c> claim, which a read has found equal to the reference's URI.
    /// </summary>
    public required string Subject { get; init; }

    /// <summary>
    /// Gets the time the token was issued: its <c>iat</c> claim.
    /// </summary>
    public required DateTimeOffset IssuedAt { get; init; }

    /// <summary>
    /// Gets the time the token expires: its <c>exp</c> claim, or <see langword="null"/> when it has none.
    /// </summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>
    /// Gets the time to live of the token: its <c>ttl</c> claim, or <see langword="null"/> when it has none. It is a
    /// hint of how long a verifier may cache the token and is never enforced.
    /// </summary>
    // See ADR-1650 decision 7.
    public TimeSpan? TimeToLive { get; init; }

    /// <summary>
    /// Gets the status list that the token carries.
    /// </summary>
    public required TokenStatusList StatusList { get; init; }
}
