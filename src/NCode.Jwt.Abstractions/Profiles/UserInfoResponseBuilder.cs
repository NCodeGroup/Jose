// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Builds the <see cref="JwtIssuanceParameters"/> of a signed UserInfo response (<c>OpenID Connect Core 1.0</c>
/// §5.3.2): the <c>iss</c>, <c>sub</c>, <c>aud</c>, <c>iat</c>, <c>nbf</c> and <c>exp</c> claims, and the end-user's
/// claims.
/// </summary>
/// <seealso href="/guides/validate-id-tokens/"/>
// See ADR-1643 decision 6 and ADR-1718.
[PublicAPI]
public sealed class UserInfoResponseBuilder : JwtProfileBuilder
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
        JoseClaimNames.Payload.Nbf,
        JoseClaimNames.Payload.Exp,
    ];

    /// <summary>
    /// Initializes a new instance of the <see cref="UserInfoResponseBuilder"/> class with the credentials and the
    /// claims that identify the OpenID Provider, the relying party and the end-user.
    /// </summary>
    /// <param name="signingCredentials">The credentials that sign the response.</param>
    /// <param name="issuer">The value of the <c>iss</c> claim, the OpenID Provider that issues the response.</param>
    /// <param name="clientId">The value of the <c>aud</c> claim, the <c>client_id</c> of the relying party.</param>
    /// <param name="subject">The value of the <c>sub</c> claim, the end-user the response describes, which must be
    /// the <c>sub</c> of the ID token.</param>
    /// <param name="issuedAt">The value of the <c>iat</c> and <c>nbf</c> claims, when the response is
    /// issued.</param>
    /// <param name="expires">The value of the <c>exp</c> claim, when the response expires.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signingCredentials"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="issuer"/>, <paramref name="clientId"/> or <paramref name="subject"/> is
    /// <see langword="null"/> or empty, or <paramref name="expires"/> is not after <paramref name="issuedAt"/>.
    /// </exception>
    public UserInfoResponseBuilder(
        JoseSigningCredentials signingCredentials,
        string issuer,
        string clientId,
        string subject,
        DateTimeOffset issuedAt,
        DateTimeOffset expires
    )
    {
        ArgumentNullException.ThrowIfNull(signingCredentials);
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        ArgumentException.ThrowIfNullOrEmpty(subject);

        if (expires <= issuedAt)
            throw new ArgumentException(
                TokenProfileClaims.ExpiresNotAfterIssuedMessage,
                nameof(expires)
            );

        SigningCredentials = signingCredentials;
        Issuer = issuer;
        ClientId = clientId;
        Subject = subject;
        IssuedAt = issuedAt;
        Expires = expires;
    }

    /// <summary>
    /// Gets the credentials that sign the response.
    /// </summary>
    public JoseSigningCredentials SigningCredentials { get; }

    /// <summary>
    /// Gets the value of the <c>iss</c> claim.
    /// </summary>
    public string Issuer { get; }

    /// <summary>
    /// Gets the value of the <c>aud</c> claim, the <c>client_id</c> of the relying party.
    /// </summary>
    public string ClientId { get; }

    /// <summary>
    /// Gets the value of the <c>sub</c> claim.
    /// </summary>
    public string Subject { get; }

    /// <summary>
    /// Gets the value of the <c>iat</c> and <c>nbf</c> claims.
    /// </summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>
    /// Gets the value of the <c>exp</c> claim.
    /// </summary>
    public DateTimeOffset Expires { get; }

    /// <summary>
    /// Gets the credentials that encrypt the response, which makes it a nested JWT, or <see langword="null"/> (the
    /// default) to leave it signed only.
    /// </summary>
    public JoseEncryptionCredentials? EncryptionCredentials { get; init; }

    /// <summary>
    /// Gets the end-user's claims, such as <c>name</c> or <c>email</c>, or <see langword="null"/> (the default) for
    /// none. They must not hold a claim that this builder writes: <c>iss</c>, <c>sub</c>, <c>aud</c>, <c>iat</c>,
    /// <c>nbf</c> or <c>exp</c>.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ExtraPayloadClaims { get; init; }

    /// <summary>
    /// Builds the <see cref="JwtIssuanceParameters"/> of the UserInfo response.
    /// </summary>
    /// <returns>The parameters that issue the response with <c>IJwtIssuer</c>.</returns>
    /// <exception cref="InvalidOperationException">
    /// <see cref="ExtraPayloadClaims"/> holds a claim that this builder writes, or
    /// <see cref="JwtProfileBuilder.StatusListReference"/> is set and the claims hold a <c>status</c> claim.
    /// </exception>
    public override JwtIssuanceParameters Build()
    {
        var claims = TokenProfileClaims.CopyExtraClaims(ExtraPayloadClaims, BuilderClaimNames);

        claims[JoseClaimNames.Payload.Sub] = Subject;

        ThrowIfStatusClaimIsHeld(claims);

        return new JwtIssuanceParameters
        {
            TokenType = JoseTokenTypes.Jwt,
            SigningCredentials = SigningCredentials,
            AddKeyIdHeader = AddKeyIdHeader,
            IncludeCertificateChain = IncludeCertificateChain,
            ExtraSignatureHeaderClaims = ExtraSignatureHeaderClaims,
            StatusListReference = StatusListReference,
            EncryptionCredentials = EncryptionCredentials,
            Issuer = Issuer,
            Audiences = [ClientId],
            IssuedAt = IssuedAt,
            NotBefore = IssuedAt,
            Expires = Expires,
            ExtraPayloadClaims = claims,
        };
    }
}
