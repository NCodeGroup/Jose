// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.StatusLists;

/// <summary>
/// Represents a status list token that has been read, whichever format it came in: its claims and its list
/// (draft-ietf-oauth-status-list-21 §5 and §6.3).
/// </summary>
[PublicAPI]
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
    /// hint of how long a verifier may cache the token and is never enforced (ADR-1650 decision 7).
    /// </summary>
    public TimeSpan? TimeToLive { get; init; }

    /// <summary>
    /// Gets the status list that the token carries.
    /// </summary>
    public required TokenStatusList StatusList { get; init; }
}
