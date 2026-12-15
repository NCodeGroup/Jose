// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Collections.Immutable;
using JetBrains.Annotations;
using Microsoft.Extensions.Primitives;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Builds the <see cref="JwtEncodingParameters"/> of a security event token (<c>RFC 8417</c> §2): a <c>typ</c> of
/// <c>secevent+jwt</c> with the <c>iss</c>, <c>aud</c>, <c>iat</c>, <c>jti</c> and <c>events</c> claims, the optional
/// <c>sub</c>, <c>sub_id</c> (<c>RFC 9493</c>), <c>txn</c>, <c>toe</c> and <c>exp</c> claims that are set, and no
/// <c>nonce</c>, so that it can't pass for an ID token.
/// </summary>
// See ADR-1641 decision 1 and ADR-1643 decision 6.
[PublicAPI]
public sealed class SecurityEventTokenBuilder : JwtProfileBuilder
{
    /// <summary>
    /// Gets the names of the claims that this builder writes, which <see cref="ExtraPayloadClaims"/> must not hold.
    /// </summary>
    private static ImmutableArray<string> BuilderClaimNames { get; } =
    [
        JoseClaimNames.Payload.Iss,
        JoseClaimNames.Payload.Sub,
        JoseClaimNames.Payload.Aud,
        JoseClaimNames.Payload.Iat,
        JoseClaimNames.Payload.Exp,
        JoseClaimNames.Payload.Jti,
        JoseClaimNames.Payload.Events,
        JoseClaimNames.Payload.Txn,
        JoseClaimNames.Payload.Toe,
        JoseClaimNames.Payload.SubId,
    ];

    /// <summary>
    /// Gets the names of the claims that this builder never writes and <see cref="ExtraPayloadClaims"/> must not hold,
    /// so that the token can't pass for an ID token.
    /// </summary>
    private static ImmutableArray<string> ProhibitedClaimNames { get; } =
    [JoseClaimNames.Payload.Nonce];

    /// <summary>
    /// Copies the events, and the members of each event, into frozen dictionaries.
    /// </summary>
    /// <param name="events">The events by type URI, each with its members.</param>
    /// <returns>The copy of the events.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="events"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="events"/> is empty, or holds an empty event type or a <see langword="null"/> event.
    /// </exception>
    private static FrozenDictionary<string, FrozenDictionary<string, object>> CopyEvents(
        IReadOnlyDictionary<string, IReadOnlyDictionary<string, object>> events
    )
    {
        ArgumentNullException.ThrowIfNull(events);

        if (events.Count == 0)
            throw new ArgumentException("No event is given.", nameof(events));

        var copy = new Dictionary<string, FrozenDictionary<string, object>>(
            events.Count,
            StringComparer.Ordinal
        );
        foreach (var (eventType, members) in events)
        {
            if (string.IsNullOrEmpty(eventType))
                throw new ArgumentException("An event type is null or empty.", nameof(events));

            if (members is null)
                throw new ArgumentException($"The event '{eventType}' is null.", nameof(events));

            copy[eventType] = members.ToFrozenDictionary(StringComparer.Ordinal);
        }

        return copy.ToFrozenDictionary(StringComparer.Ordinal);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="SecurityEventTokenBuilder"/> class with the credentials and the
    /// claims that <c>RFC 8417</c> §2.2 requires, which it copies once.
    /// </summary>
    /// <param name="signingCredentials">The credentials that sign the token.</param>
    /// <param name="issuer">The value of the <c>iss</c> claim, the transmitter that issues the token.</param>
    /// <param name="audience">The value of the <c>aud</c> claim, the receivers the token is for.</param>
    /// <param name="issuedAt">The value of the <c>iat</c> claim, when the token is issued.</param>
    /// <param name="events">The members of the <c>events</c> claim: each event's type URI, with the members of its
    /// payload.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signingCredentials"/> or <paramref name="events"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="issuer"/> is <see langword="null"/> or empty, <paramref name="audience"/> is empty or holds an
    /// empty audience, <paramref name="events"/> is empty, or it holds an empty event type or a <see langword="null"/>
    /// event.
    /// </exception>
    public SecurityEventTokenBuilder(
        JoseSigningCredentials signingCredentials,
        string issuer,
        StringValues audience,
        DateTimeOffset issuedAt,
        IReadOnlyDictionary<string, IReadOnlyDictionary<string, object>> events
    )
    {
        ArgumentNullException.ThrowIfNull(signingCredentials);
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        TokenProfileArguments.ThrowIfAnyAudienceIsEmpty(audience);
        var copiedEvents = CopyEvents(events);

        SigningCredentials = signingCredentials;
        Issuer = issuer;
        Audience = audience;
        IssuedAt = issuedAt;
        Events = copiedEvents;
    }

    /// <summary>
    /// Gets the credentials that sign the token.
    /// </summary>
    public JoseSigningCredentials SigningCredentials { get; }

    /// <summary>
    /// Gets the value of the <c>iss</c> claim.
    /// </summary>
    public string Issuer { get; }

    /// <summary>
    /// Gets the value of the <c>aud</c> claim.
    /// </summary>
    public StringValues Audience { get; }

    /// <summary>
    /// Gets the value of the <c>iat</c> claim.
    /// </summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>
    /// Gets the members of the <c>events</c> claim: each event's type URI, with the members of its payload.
    /// </summary>
    public FrozenDictionary<string, FrozenDictionary<string, object>> Events { get; }

    /// <summary>
    /// Gets the value of the <c>sub</c> claim, the principal the events are about, or <see langword="null"/> (the
    /// default) for no <c>sub</c> claim.
    /// </summary>
    public string? Subject { get; init; }

    /// <summary>
    /// Gets the members of the <c>sub_id</c> claim, the subject identifier (<c>RFC 9493</c>), which must hold a
    /// non-empty string <c>format</c> member, or <see langword="null"/> (the default) for no <c>sub_id</c> claim.
    /// </summary>
    public IReadOnlyDictionary<string, object>? SubjectIdentifier { get; init; }

    /// <summary>
    /// Gets the value of the <c>txn</c> claim, the transaction identifier, or <see langword="null"/> (the default) for
    /// no <c>txn</c> claim.
    /// </summary>
    public string? TransactionId { get; init; }

    /// <summary>
    /// Gets the value of the <c>toe</c> claim, when the events occurred, or <see langword="null"/> (the default) for no
    /// <c>toe</c> claim.
    /// </summary>
    public DateTimeOffset? TimeOfEvent { get; init; }

    /// <summary>
    /// Gets the value of the <c>exp</c> claim, which must be after <see cref="IssuedAt"/>, or <see langword="null"/>
    /// (the default) for no <c>exp</c> claim, as <c>RFC 8417</c> §2.2 advises.
    /// </summary>
    public DateTimeOffset? Expires { get; init; }

    /// <summary>
    /// Gets the value of the <c>jti</c> claim, or <see langword="null"/> (the default) to write 16 random bytes as
    /// base64url text, anew on each call to <see cref="Build"/>.
    /// </summary>
    public string? TokenId { get; init; }

    /// <summary>
    /// Gets the credentials that encrypt the token, which makes it a nested JWT, or <see langword="null"/> (the
    /// default) to leave it signed only.
    /// </summary>
    public JoseEncryptionCredentials? EncryptionCredentials { get; init; }

    /// <summary>
    /// Gets other claims to write, or <see langword="null"/> (the default) for none. They must not hold a claim that
    /// this builder writes or prohibits: <c>iss</c>, <c>sub</c>, <c>aud</c>, <c>iat</c>, <c>exp</c>, <c>jti</c>,
    /// <c>events</c>, <c>txn</c>, <c>toe</c>, <c>sub_id</c> or <c>nonce</c>.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ExtraPayloadClaims { get; init; }

    /// <summary>
    /// Builds the <see cref="JwtEncodingParameters"/> of the security event token.
    /// </summary>
    /// <returns>The parameters that encode the token with <c>IJwtEncoder</c>.</returns>
    /// <exception cref="InvalidOperationException">
    /// <see cref="Subject"/> or <see cref="TransactionId"/> is empty, <see cref="SubjectIdentifier"/> has no non-empty
    /// string <c>format</c> member, <see cref="Expires"/> is not after <see cref="IssuedAt"/>,
    /// <see cref="TokenId"/> is empty, or <see cref="ExtraPayloadClaims"/> holds a claim that this builder writes or
    /// prohibits.
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// <see cref="JwtProfileBuilder.StatusListReference"/> is set and the claims hold a <c>status</c> claim.
    /// </exception>
    public override JwtEncodingParameters Build()
    {
        var subjectIdentifier = CopySubjectIdentifier();
        ThrowIfInvalid(subjectIdentifier);

        var tokenId = TokenProfileClaims.GetTokenId(TokenId);
        var claims = TokenProfileClaims.CopyExtraClaims(
            ExtraPayloadClaims,
            BuilderClaimNames,
            ProhibitedClaimNames,
            "a security event token"
        );

        claims[JoseClaimNames.Payload.Jti] = tokenId;
        claims[JoseClaimNames.Payload.Events] = CreateEventsClaim();

        if (Subject is not null)
            claims[JoseClaimNames.Payload.Sub] = Subject;

        if (subjectIdentifier is not null)
            claims[JoseClaimNames.Payload.SubId] = subjectIdentifier;

        if (TransactionId is not null)
            claims[JoseClaimNames.Payload.Txn] = TransactionId;

        if (TimeOfEvent is { } timeOfEvent)
            claims[JoseClaimNames.Payload.Toe] = timeOfEvent.ToUnixTimeSeconds();

        ThrowIfStatusClaimIsHeld(claims);

        return new JwtEncodingParameters
        {
            TokenType = JoseTokenTypes.SecurityEventJwt,
            EnsureTokenLifetime = false,
            SigningCredentials = SigningCredentials,
            AddKeyIdHeader = AddKeyIdHeader,
            IncludeCertificateChain = IncludeCertificateChain,
            ExtraSignatureHeaderClaims = ExtraSignatureHeaderClaims,
            StatusListReference = StatusListReference,
            EncryptionCredentials = EncryptionCredentials,
            Issuer = Issuer,
            Audience = Audience,
            IssuedAt = IssuedAt,
            Expires = Expires,
            ExtraPayloadClaims = claims,
        };
    }

    /// <summary>
    /// Copies <see cref="SubjectIdentifier"/> once, so that <see cref="Build"/> checks the members it writes.
    /// </summary>
    /// <returns>An ordinal dictionary of the members, or <see langword="null"/> when no subject identifier is set.</returns>
    private Dictionary<string, object>? CopySubjectIdentifier() =>
        SubjectIdentifier is null
            ? null
            : new Dictionary<string, object>(SubjectIdentifier, StringComparer.Ordinal);

    /// <summary>
    /// Checks the optional values that <see cref="Build"/> writes.
    /// </summary>
    /// <param name="subjectIdentifier">The copy of <see cref="SubjectIdentifier"/> that <see cref="Build"/> writes, or
    /// <see langword="null"/> for none.</param>
    /// <exception cref="InvalidOperationException">
    /// <see cref="Subject"/> or <see cref="TransactionId"/> is empty, <see cref="SubjectIdentifier"/> has no non-empty
    /// string <c>format</c> member, or <see cref="Expires"/> is not after <see cref="IssuedAt"/>.
    /// </exception>
    private void ThrowIfInvalid(Dictionary<string, object>? subjectIdentifier)
    {
        if (Subject is { Length: 0 })
            throw new InvalidOperationException("The subject is empty.");

        if (TransactionId is { Length: 0 })
            throw new InvalidOperationException("The transaction identifier is empty.");

        if (subjectIdentifier is not null && !SubjectIdentifierFormat.IsPresent(subjectIdentifier))
            throw new InvalidOperationException(
                "The subject identifier has no non-empty string 'format' member."
            );

        if (Expires is { } expires && expires <= IssuedAt)
            throw new InvalidOperationException(TokenProfileClaims.ExpiresNotAfterIssuedMessage);
    }

    /// <summary>
    /// Creates the value of the <c>events</c> claim, a copy that the encoder can write.
    /// </summary>
    /// <returns>An ordinal dictionary of the events, each an ordinal dictionary of its members.</returns>
    private Dictionary<string, object> CreateEventsClaim()
    {
        var eventsClaim = new Dictionary<string, object>(Events.Count, StringComparer.Ordinal);
        foreach (var (eventType, members) in Events)
        {
            eventsClaim[eventType] = new Dictionary<string, object>(
                members,
                StringComparer.Ordinal
            );
        }

        return eventsClaim;
    }
}
