// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Cose;
using NCode.Jose.StatusLists;

namespace NCode.Cwt.StatusLists;

/// <summary>
/// Describes a CWT status list token to issue (draft-ietf-oauth-status-list-21 §5.2): the claims it carries and how it
/// is protected.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1648 decision 3 and ADR-1650 decision 6.
[PublicAPI]
[Experimental("NCJEXP0002")]
public sealed class CwtStatusListTokenParameters
{
    /// <summary>
    /// Gets the credentials that protect the token: a signature algorithm yields a <c>COSE_Sign1</c> message.
    /// </summary>
    public required CoseCredentials Credentials { get; init; }

    /// <summary>
    /// Gets the <c>iss</c> claim, the issuer of the status list.
    /// </summary>
    public required string Issuer { get; init; }

    /// <summary>
    /// Gets the URI the list is served at, written as the <c>sub</c> claim.
    /// </summary>
    public required string Uri { get; init; }

    /// <summary>
    /// Gets the status list the token carries. It is compressed when the token is issued.
    /// </summary>
    public required TokenStatusList StatusList { get; init; }

    /// <summary>
    /// Gets the <c>exp</c> claim: this library always writes it on a status list token.
    /// </summary>
    // See ADR-1650 decision 6.
    public required DateTimeOffset ExpiresAt { get; init; }

    /// <summary>
    /// Gets the <c>iat</c> claim; the current time when <see langword="null"/>.
    /// </summary>
    public DateTimeOffset? IssuedAt { get; init; }

    /// <summary>
    /// Gets the time to live of the token, written as the <c>ttl</c> claim in whole seconds: how long a verifier may
    /// cache it. No <c>ttl</c> claim is written when it is <see langword="null"/>.
    /// </summary>
    public TimeSpan? TimeToLive { get; init; }
}
