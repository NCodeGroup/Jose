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
/// Builds the <see cref="JwtIssuanceParameters"/> of a request object (<c>RFC 9101</c> §4 and §5): a <c>typ</c> of
/// <c>oauth-authz-req+jwt</c>, the client as <c>iss</c> and as the <c>client_id</c> claim, the issuer identifier of the
/// authorization server as the sole <c>aud</c>, a random <c>jti</c>, an <c>nbf</c> equal to <c>iat</c> and a short
/// <c>exp</c>, beside the authorization request parameters it is given. Signed only, it is a signed request object;
/// with <see cref="EncryptionCredentials"/> it is signed and then encrypted, a nested JWT.
/// </summary>
/// <seealso href="/guides/secure-authorization-requests-and-responses/"/>
// See ADR-1641 decision 1, ADR-1643 decision 6 and ADR-1645.
[PublicAPI]
public sealed class RequestObjectBuilder : JwtProfileBuilder
{
    /// <summary>
    /// Gets the lifetime of a request object when <see cref="Lifetime"/> is not set.
    /// </summary>
    private static TimeSpan DefaultLifetime { get; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets the names of the claims that this builder writes, which <see cref="RequestParameters"/> must not hold.
    /// </summary>
    private static ImmutableArray<string> BuilderClaimNames { get; } =
    [
        JoseClaimNames.Payload.Iss,
        JoseClaimNames.Payload.Aud,
        JoseClaimNames.Payload.ClientId,
        JoseClaimNames.Payload.Iat,
        JoseClaimNames.Payload.Nbf,
        JoseClaimNames.Payload.Exp,
        JoseClaimNames.Payload.Jti,
    ];

    /// <summary>
    /// Gets the names of the parameters that a request object must not hold (<c>RFC 9101</c> §4).
    /// </summary>
    private static ImmutableArray<string> ProhibitedParameterNames { get; } =
    [AuthorizationParameterNames.Request, AuthorizationParameterNames.RequestUri];

    /// <summary>
    /// Copies the request parameters and checks the copy.
    /// </summary>
    /// <param name="requestParameters">The parameters to copy.</param>
    /// <returns>The copy, which a later change to <paramref name="requestParameters"/> doesn't reach.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="requestParameters"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException"><paramref name="requestParameters"/> holds an empty name, a
    /// <see langword="null"/> value, a claim that this builder writes, or a parameter that a request object must not
    /// hold.</exception>
    private static FrozenDictionary<string, object> CopyParameters(
        IReadOnlyDictionary<string, object> requestParameters
    )
    {
        var copy = TokenProfileClaims.CopyParameters(
            requestParameters,
            "request",
            BuilderClaimNames,
            nameof(requestParameters)
        );

        foreach (var parameterName in ProhibitedParameterNames)
        {
            if (copy.ContainsKey(parameterName))
                throw new ArgumentException(
                    $"The request parameters hold the '{parameterName}' parameter, which a request object must not hold.",
                    nameof(requestParameters)
                );
        }

        return copy;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="RequestObjectBuilder"/> class with the credentials, the values of
    /// the claims that identify the client and the authorization server, and the authorization request parameters.
    /// </summary>
    /// <param name="signingCredentials">The credentials that sign the request object.</param>
    /// <param name="clientId">The value of the <c>iss</c> and <c>client_id</c> claims, the identifier of the
    /// client.</param>
    /// <param name="authorizationServerIssuer">The value of the <c>aud</c> claim, the issuer identifier of the
    /// authorization server that validates the request object.</param>
    /// <param name="issuedAt">The value of the <c>iat</c> and <c>nbf</c> claims, when the request object is
    /// issued.</param>
    /// <param name="requestParameters">The authorization request parameters, such as <c>response_type</c>,
    /// <c>redirect_uri</c>, <c>scope</c> and <c>state</c>, which the request object carries as claims. The builder
    /// copies them.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signingCredentials"/>, <paramref name="clientId"/>,
    /// <paramref name="authorizationServerIssuer"/> or <paramref name="requestParameters"/> is
    /// <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="clientId"/> or <paramref name="authorizationServerIssuer"/> is empty, or
    /// <paramref name="requestParameters"/> holds an empty name, a <see langword="null"/> value, a claim that this
    /// builder writes (<c>iss</c>, <c>aud</c>, <c>client_id</c>, <c>iat</c>, <c>nbf</c>, <c>exp</c> or <c>jti</c>), or
    /// the <c>request</c> or <c>request_uri</c> parameter, which a request object must not hold.
    /// </exception>
    public RequestObjectBuilder(
        JoseSigningCredentials signingCredentials,
        string clientId,
        string authorizationServerIssuer,
        DateTimeOffset issuedAt,
        IReadOnlyDictionary<string, object> requestParameters
    )
    {
        ArgumentNullException.ThrowIfNull(signingCredentials);
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        ArgumentException.ThrowIfNullOrEmpty(authorizationServerIssuer);

        SigningCredentials = signingCredentials;
        ClientId = clientId;
        AuthorizationServerIssuer = authorizationServerIssuer;
        IssuedAt = issuedAt;
        RequestParameters = CopyParameters(requestParameters);
    }

    /// <summary>
    /// Gets the credentials that sign the request object.
    /// </summary>
    public JoseSigningCredentials SigningCredentials { get; }

    /// <summary>
    /// Gets the value of the <c>iss</c> and <c>client_id</c> claims.
    /// </summary>
    public string ClientId { get; }

    /// <summary>
    /// Gets the value of the <c>aud</c> claim.
    /// </summary>
    public string AuthorizationServerIssuer { get; }

    /// <summary>
    /// Gets the value of the <c>iat</c> and <c>nbf</c> claims.
    /// </summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>
    /// Gets the authorization request parameters that the request object carries as claims, as the builder copied
    /// them.
    /// </summary>
    public FrozenDictionary<string, object> RequestParameters { get; }

    /// <summary>
    /// Gets the time from <see cref="IssuedAt"/> to the <c>exp</c> claim, five minutes by default. It must be
    /// positive, and an authorization server that sets <see cref="ValidateRequestObjectOptions.MaxLifetime"/> refuses
    /// a request object that lasts longer.
    /// </summary>
    public TimeSpan Lifetime { get; init; } = DefaultLifetime;

    /// <summary>
    /// Gets the value of the <c>jti</c> claim, or <see langword="null"/> (the default) to write 16 random bytes as
    /// base64url text, anew on each call to <see cref="Build"/>.
    /// </summary>
    public string? TokenId { get; init; }

    /// <summary>
    /// Gets the credentials that encrypt the request object, which makes it a nested JWT, or
    /// <see langword="null"/> (the default) to leave it signed only.
    /// </summary>
    public JoseEncryptionCredentials? EncryptionCredentials { get; init; }

    /// <summary>
    /// Builds the <see cref="JwtIssuanceParameters"/> of the request object.
    /// </summary>
    /// <returns>The parameters that issue the request object with <c>IJwtIssuer</c>.</returns>
    /// <exception cref="InvalidOperationException">
    /// <see cref="Lifetime"/> is not positive or runs past the largest time, <see cref="TokenId"/> is empty, or
    /// <see cref="JwtProfileBuilder.StatusListReference"/> is set and the claims hold a <c>status</c> claim.
    /// </exception>
    public override JwtIssuanceParameters Build()
    {
        var expires = TokenProfileClaims.GetExpires(IssuedAt, Lifetime, "request object");
        var tokenId = TokenProfileClaims.GetTokenId(TokenId);

        var claims = new Dictionary<string, object>(RequestParameters, StringComparer.Ordinal)
        {
            [JoseClaimNames.Payload.ClientId] = ClientId,
            [JoseClaimNames.Payload.Jti] = tokenId,
        };

        ThrowIfStatusClaimIsHeld(claims);

        return new JwtIssuanceParameters
        {
            TokenType = JoseTokenTypes.AuthorizationRequestJwt,
            SigningCredentials = SigningCredentials,
            AddKeyIdHeader = AddKeyIdHeader,
            IncludeCertificateChain = IncludeCertificateChain,
            ExtraSignatureHeaderClaims = ExtraSignatureHeaderClaims,
            StatusListReference = StatusListReference,
            EncryptionCredentials = EncryptionCredentials,
            Issuer = ClientId,
            Audiences = [AuthorizationServerIssuer],
            IssuedAt = IssuedAt,
            NotBefore = IssuedAt,
            Expires = expires,
            ExtraPayloadClaims = claims,
        };
    }
}
