// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Builds the <see cref="JwtIssuanceParameters"/> of a logout token (<c>OpenID Connect Back-Channel Logout 1.0</c>
/// §2.4): a <c>typ</c> of <c>logout+jwt</c> with the <c>iss</c>, <c>aud</c>, <c>iat</c>, <c>exp</c>, <c>jti</c> and
/// <c>events</c> claims, the <c>sub</c> and <c>sid</c> claims that are set, and no <c>nonce</c>, so that it can't pass
/// for an ID token.
/// </summary>
/// <seealso href="/guides/issue-and-validate-security-event-tokens/"/>
// See ADR-1641 decision 1 and ADR-1643 decision 6.
[PublicAPI]
public sealed class LogoutTokenBuilder : JwtProfileBuilder
{
    /// <summary>
    /// Gets the lifetime of a token when <see cref="Lifetime"/> is not set.
    /// </summary>
    private static TimeSpan DefaultLifetime { get; } = TimeSpan.FromMinutes(2);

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
        JoseClaimNames.Payload.Sid,
    ];

    /// <summary>
    /// Gets the names of the claims that this builder never writes and <see cref="ExtraPayloadClaims"/> must not hold,
    /// so that the token can't pass for an ID token.
    /// </summary>
    private static ImmutableArray<string> ProhibitedClaimNames { get; } =
    [JoseClaimNames.Payload.Nonce];

    /// <summary>
    /// Initializes a new instance of the <see cref="LogoutTokenBuilder"/> class with the credentials and the values of
    /// the claims that identify the OpenID Provider and the relying party.
    /// </summary>
    /// <param name="signingCredentials">The credentials that sign the token.</param>
    /// <param name="issuer">The value of the <c>iss</c> claim, the OpenID Provider that issues the token.</param>
    /// <param name="clientId">The value of the <c>aud</c> claim, the <c>client_id</c> of the relying party.</param>
    /// <param name="issuedAt">The value of the <c>iat</c> claim, when the token is issued.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signingCredentials"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="issuer"/> or <paramref name="clientId"/> is <see langword="null"/> or empty.
    /// </exception>
    public LogoutTokenBuilder(
        JoseSigningCredentials signingCredentials,
        string issuer,
        string clientId,
        DateTimeOffset issuedAt
    )
    {
        ArgumentNullException.ThrowIfNull(signingCredentials);
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        ArgumentException.ThrowIfNullOrEmpty(clientId);

        SigningCredentials = signingCredentials;
        Issuer = issuer;
        ClientId = clientId;
        IssuedAt = issuedAt;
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
    public string ClientId { get; }

    /// <summary>
    /// Gets the value of the <c>iat</c> claim.
    /// </summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>
    /// Gets the value of the <c>sub</c> claim, the end user to log out, or <see langword="null"/> (the default) for no
    /// <c>sub</c> claim. The token needs a subject, a session or both.
    /// </summary>
    public string? Subject { get; init; }

    /// <summary>
    /// Gets the value of the <c>sid</c> claim, the session to log out, or <see langword="null"/> (the default) for no
    /// <c>sid</c> claim. The token needs a subject, a session or both.
    /// </summary>
    public string? SessionId { get; init; }

    /// <summary>
    /// Gets the time from <see cref="IssuedAt"/> to the <c>exp</c> claim, two minutes by default: a logout token is
    /// posted at once, and a short <c>exp</c> bounds the time a replay is possible. It must be positive.
    /// </summary>
    public TimeSpan Lifetime { get; init; } = DefaultLifetime;

    /// <summary>
    /// Gets the value of the <c>jti</c> claim, or <see langword="null"/> (the default) to write 16 random bytes as
    /// base64url text, anew on each call to <see cref="Build"/>.
    /// </summary>
    public string? TokenId { get; init; }

    /// <summary>
    /// Gets the credentials that encrypt the token, which makes it a nested JWT whose JWE header replicates the
    /// <c>iss</c> claim, as <c>OpenID Connect Back-Channel Logout 1.0</c> §2.4 asks, or <see langword="null"/> (the
    /// default) to leave it signed only.
    /// </summary>
    public JoseEncryptionCredentials? EncryptionCredentials { get; init; }

    /// <summary>
    /// Gets other claims to write, or <see langword="null"/> (the default) for none. They must not hold a claim that
    /// this builder writes or prohibits: <c>iss</c>, <c>sub</c>, <c>aud</c>, <c>iat</c>, <c>exp</c>, <c>jti</c>,
    /// <c>events</c>, <c>sid</c> or <c>nonce</c>.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ExtraPayloadClaims { get; init; }

    /// <summary>
    /// Builds the <see cref="JwtIssuanceParameters"/> of the logout token.
    /// </summary>
    /// <returns>The parameters that issue the token with <c>IJwtIssuer</c>.</returns>
    /// <exception cref="InvalidOperationException">
    /// Neither <see cref="Subject"/> nor <see cref="SessionId"/> is set, one of them is empty, <see cref="Lifetime"/>
    /// is not positive or runs past the largest time, <see cref="TokenId"/> is empty,
    /// <see cref="ExtraPayloadClaims"/> holds a claim that this builder writes or prohibits, or
    /// <see cref="JwtProfileBuilder.StatusListReference"/> is set and the claims hold a <c>status</c> claim.
    /// </exception>
    public override JwtIssuanceParameters Build()
    {
        ThrowIfNoSubjectOrSession();

        var expires = TokenProfileClaims.GetExpires(IssuedAt, Lifetime, "token");
        var tokenId = TokenProfileClaims.GetTokenId(TokenId);
        var claims = TokenProfileClaims.CopyExtraClaims(
            ExtraPayloadClaims,
            BuilderClaimNames,
            ProhibitedClaimNames,
            "a logout token"
        );

        claims[JoseClaimNames.Payload.Jti] = tokenId;
        claims[JoseClaimNames.Payload.Events] = new Dictionary<string, object>(
            StringComparer.Ordinal
        )
        {
            [SecurityEventTypes.BackChannelLogout] = new Dictionary<string, object>(
                StringComparer.Ordinal
            ),
        };

        if (Subject is not null)
            claims[JoseClaimNames.Payload.Sub] = Subject;

        if (SessionId is not null)
            claims[JoseClaimNames.Payload.Sid] = SessionId;

        ThrowIfStatusClaimIsHeld(claims);

        var encryptionHeaderClaims = GetEncryptionHeaderClaims();

        return new JwtIssuanceParameters
        {
            TokenType = JoseTokenTypes.LogoutJwt,
            EnsureTokenLifetime = false,
            SigningCredentials = SigningCredentials,
            AddKeyIdHeader = AddKeyIdHeader,
            IncludeCertificateChain = IncludeCertificateChain,
            ExtraSignatureHeaderClaims = ExtraSignatureHeaderClaims,
            StatusListReference = StatusListReference,
            EncryptionCredentials = EncryptionCredentials,
            ExtraEncryptionHeaderClaims = encryptionHeaderClaims,
            Issuer = Issuer,
            Audiences = [ClientId],
            IssuedAt = IssuedAt,
            Expires = expires,
            ExtraPayloadClaims = claims,
        };
    }

    /// <summary>
    /// Gets the claims to write to the JWE header: the <c>iss</c> claim, replicated from the payload as
    /// <c>RFC 7519</c> §5.3 describes, when <see cref="EncryptionCredentials"/> is set, or <see langword="null"/> for a
    /// token that is signed only.
    /// </summary>
    /// <returns>The claims of the JWE header, or <see langword="null"/>.</returns>
    // OpenID Connect Back-Channel Logout 1.0 §2.4: an encrypted logout token SHOULD replicate 'iss' in its JWE header.
    private Dictionary<string, object>? GetEncryptionHeaderClaims()
    {
        if (EncryptionCredentials is null)
            return null;

        return new Dictionary<string, object>(1, StringComparer.Ordinal)
        {
            [JoseClaimNames.Payload.Iss] = Issuer,
        };
    }

    /// <summary>
    /// Checks that the token names a subject, a session or both, and that neither is empty.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// Neither <see cref="Subject"/> nor <see cref="SessionId"/> is set, or one of them is empty.
    /// </exception>
    private void ThrowIfNoSubjectOrSession()
    {
        if (Subject is null && SessionId is null)
            throw new InvalidOperationException(
                "A logout token needs a subject, a session or both."
            );

        if (Subject is { Length: 0 })
            throw new InvalidOperationException("The subject is empty.");

        if (SessionId is { Length: 0 })
            throw new InvalidOperationException("The session identifier is empty.");
    }
}
