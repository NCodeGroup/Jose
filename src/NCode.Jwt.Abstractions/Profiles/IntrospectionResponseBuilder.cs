// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Collections.Immutable;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Builds the <see cref="JwtIssuanceParameters"/> of a JWT introspection response (<c>RFC 9701</c> §5): a <c>typ</c>
/// of <c>token-introspection+jwt</c> with the <c>iss</c>, <c>aud</c>, <c>iat</c> and <c>token_introspection</c>
/// claims and no <c>exp</c> or <c>nbf</c>, so that it can't pass for an access token.
/// </summary>
/// <seealso href="/guides/issue-and-validate-access-tokens/"/>
// See ADR-1643 decision 6.
[PublicAPI]
public sealed class IntrospectionResponseBuilder : JwtProfileBuilder
{
    /// <summary>
    /// The name of the member that states whether the token is active (<c>RFC 7662</c> §2.2).
    /// </summary>
    private const string ActiveMember = "active";

    /// <summary>
    /// Gets the names of the claims that this builder writes, which <see cref="ExtraPayloadClaims"/> must not hold.
    /// </summary>
    private static ImmutableArray<string> BuilderClaimNames { get; } =
    [
        JoseClaimNames.Payload.Iss,
        JoseClaimNames.Payload.Aud,
        JoseClaimNames.Payload.Iat,
        JoseClaimNames.Payload.TokenIntrospection,
    ];

    /// <summary>
    /// Gets the names of the claims that this builder never writes and <see cref="ExtraPayloadClaims"/> must not hold,
    /// so that the response can't pass for an access token.
    /// </summary>
    private static ImmutableArray<string> ProhibitedClaimNames { get; } =
    [JoseClaimNames.Payload.Sub, JoseClaimNames.Payload.Exp, JoseClaimNames.Payload.Nbf];

    /// <summary>
    /// Initializes a new instance of the <see cref="IntrospectionResponseBuilder"/> class with the credentials and the
    /// claims that <c>RFC 9701</c> §5 requires.
    /// </summary>
    /// <param name="signingCredentials">The credentials that sign the response.</param>
    /// <param name="issuer">The value of the <c>iss</c> claim, the authorization server that responds.</param>
    /// <param name="audiences">The audiences of the token, the value of its <c>aud</c> claim, the resource servers the
    /// response is for.</param>
    /// <param name="issuedAt">The value of the <c>iat</c> claim, when the response is issued.</param>
    /// <param name="tokenIntrospection">
    /// The members of the <c>token_introspection</c> claim, the introspection response of <c>RFC 7662</c> §2.2, with a
    /// boolean <c>active</c> member, which stands alone when it is <see langword="false"/>.
    /// </param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signingCredentials"/> or <paramref name="tokenIntrospection"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="issuer"/> is <see langword="null"/> or empty, <paramref name="audiences"/> is empty or holds an
    /// empty audience, <paramref name="tokenIntrospection"/> has no boolean <c>active</c> member, or it is inactive and
    /// holds another member.
    /// </exception>
    public IntrospectionResponseBuilder(
        JoseSigningCredentials signingCredentials,
        string issuer,
        IReadOnlyList<string> audiences,
        DateTimeOffset issuedAt,
        IReadOnlyDictionary<string, object> tokenIntrospection
    )
    {
        ArgumentNullException.ThrowIfNull(signingCredentials);
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        TokenProfileArguments.ThrowIfAnyAudienceIsEmpty(audiences);
        ThrowIfNotAResponse(tokenIntrospection);

        SigningCredentials = signingCredentials;
        Issuer = issuer;
        Audiences = [.. audiences];
        IssuedAt = issuedAt;
        TokenIntrospection = tokenIntrospection.ToFrozenDictionary(StringComparer.Ordinal);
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
    /// Gets the audiences of the token, the value of its <c>aud</c> claim.
    /// </summary>
    public IReadOnlyList<string> Audiences { get; }

    /// <summary>
    /// Gets the value of the <c>iat</c> claim.
    /// </summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>
    /// Gets the members of the <c>token_introspection</c> claim, the introspection response of <c>RFC 7662</c> §2.2.
    /// </summary>
    public FrozenDictionary<string, object> TokenIntrospection { get; }

    /// <summary>
    /// Gets the credentials that encrypt the response, which makes it a nested JWT, or <see langword="null"/> (the
    /// default) to leave it signed only.
    /// </summary>
    public JoseEncryptionCredentials? EncryptionCredentials { get; init; }

    /// <summary>
    /// Gets other claims to write, or <see langword="null"/> (the default) for none. They must not hold a claim that
    /// this builder writes, <c>iss</c>, <c>aud</c>, <c>iat</c> or <c>token_introspection</c>, nor <c>sub</c>,
    /// <c>exp</c> or <c>nbf</c>, which it never writes, so that the response can't pass for an access token.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ExtraPayloadClaims { get; init; }

    /// <summary>
    /// Builds the <see cref="JwtIssuanceParameters"/> of the introspection response.
    /// </summary>
    /// <returns>The parameters that issue the response with <c>IJwtIssuer</c>.</returns>
    /// <exception cref="InvalidOperationException">
    /// <see cref="ExtraPayloadClaims"/> holds a claim that this builder writes or prohibits, or
    /// <see cref="JwtProfileBuilder.StatusListReference"/> is set and the claims hold a <c>status</c> claim.
    /// </exception>
    public override JwtIssuanceParameters Build()
    {
        var claims = TokenProfileClaims.CopyExtraClaims(
            ExtraPayloadClaims,
            BuilderClaimNames,
            ProhibitedClaimNames,
            "an introspection response"
        );
        var tokenIntrospection = new Dictionary<string, object>(
            TokenIntrospection,
            StringComparer.Ordinal
        );

        claims[JoseClaimNames.Payload.TokenIntrospection] = tokenIntrospection;

        ThrowIfStatusClaimIsHeld(claims);

        return new JwtIssuanceParameters
        {
            TokenType = JoseTokenTypes.TokenIntrospectionJwt,
            EnsureTokenLifetime = false,
            SigningCredentials = SigningCredentials,
            AddKeyIdHeader = AddKeyIdHeader,
            IncludeCertificateChain = IncludeCertificateChain,
            ExtraSignatureHeaderClaims = ExtraSignatureHeaderClaims,
            StatusListReference = StatusListReference,
            EncryptionCredentials = EncryptionCredentials,
            Issuer = Issuer,
            Audiences = Audiences,
            IssuedAt = IssuedAt,
            ExtraPayloadClaims = claims,
        };
    }

    /// <summary>
    /// Checks that <paramref name="tokenIntrospection"/> is an introspection response of <c>RFC 7662</c> §2.2: it
    /// has a boolean <c>active</c> member, which stands alone when it is <see langword="false"/>.
    /// </summary>
    /// <param name="tokenIntrospection">The members of the introspection response.</param>
    /// <exception cref="ArgumentNullException"><paramref name="tokenIntrospection"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="tokenIntrospection"/> has no boolean <c>active</c> member, or it is inactive and holds another
    /// member.
    /// </exception>
    private static void ThrowIfNotAResponse(IReadOnlyDictionary<string, object> tokenIntrospection)
    {
        ArgumentNullException.ThrowIfNull(tokenIntrospection);

        if (
            !tokenIntrospection.TryGetValue(ActiveMember, out var value) || value is not bool active
        )
            throw new ArgumentException(
                "The token introspection response has no boolean 'active' member.",
                nameof(tokenIntrospection)
            );

        if (!active && tokenIntrospection.Count > 1)
            throw new ArgumentException(
                "An inactive token introspection response holds only its 'active' member.",
                nameof(tokenIntrospection)
            );
    }
}
