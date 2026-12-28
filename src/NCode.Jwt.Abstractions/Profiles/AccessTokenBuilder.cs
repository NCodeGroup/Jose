// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Security.Claims;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Builds the <see cref="JwtIssuanceParameters"/> of a JWT access token (<c>RFC 9068</c> §2): a <c>typ</c> of
/// <c>at+jwt</c> unless <see cref="TokenType"/> names another, the required claims, the optional claims that are set,
/// and the caller's own claims.
/// </summary>
/// <seealso href="/guides/issue-and-validate-access-tokens/"/>
// See ADR-1643 decision 6 and ADR-1729.
[PublicAPI]
public sealed class AccessTokenBuilder : JwtProfileBuilder
{
    /// <summary>
    /// Gets the names of the claims that the issuer writes from the parameters this builder returns, which
    /// <see cref="SubjectClaims"/> and <see cref="ExtraPayloadClaims"/> must not hold.
    /// </summary>
    private static ImmutableArray<string> IssuerClaimNames { get; } =
    [
        JoseClaimNames.Payload.Iss,
        JoseClaimNames.Payload.Aud,
        JoseClaimNames.Payload.Iat,
        JoseClaimNames.Payload.Exp,
    ];

    /// <summary>
    /// Gets the names of <see cref="IssuerClaimNames"/> and <c>nbf</c>, which is refused while
    /// <see cref="NotBefore"/> is set, since the issuer then writes it.
    /// </summary>
    private static ImmutableArray<string> IssuerAndNotBeforeClaimNames { get; } =
    [.. IssuerClaimNames, JoseClaimNames.Payload.Nbf];

    /// <summary>
    /// Initializes a new instance of the <see cref="AccessTokenBuilder"/> class with the credentials and the seven
    /// claims that <c>RFC 9068</c> §2.2 requires.
    /// </summary>
    /// <param name="signingCredentials">The credentials that sign the token.</param>
    /// <param name="issuer">The value of the <c>iss</c> claim, the authorization server that issues the token.</param>
    /// <param name="audiences">The audiences of the token, the value of its <c>aud</c> claim, the identifiers of the
    /// resource server.</param>
    /// <param name="subject">The value of the <c>sub</c> claim, the resource owner the token acts for.</param>
    /// <param name="clientId">The value of the <c>client_id</c> claim, the client the token is issued to.</param>
    /// <param name="tokenId">The value of the <c>jti</c> claim, the unique identifier of the token.</param>
    /// <param name="issuedAt">The value of the <c>iat</c> claim, when the token is issued.</param>
    /// <param name="expires">The value of the <c>exp</c> claim, when the token expires.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signingCredentials"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="issuer"/>, <paramref name="subject"/>, <paramref name="clientId"/> or
    /// <paramref name="tokenId"/> is <see langword="null"/> or empty, <paramref name="audiences"/> is empty or holds an
    /// empty audience, or <paramref name="expires"/> is not after <paramref name="issuedAt"/>.
    /// </exception>
    public AccessTokenBuilder(
        JoseSigningCredentials signingCredentials,
        string issuer,
        IReadOnlyList<string> audiences,
        string subject,
        string clientId,
        string tokenId,
        DateTimeOffset issuedAt,
        DateTimeOffset expires
    )
    {
        ArgumentNullException.ThrowIfNull(signingCredentials);
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        TokenProfileArguments.ThrowIfAnyAudienceIsEmpty(audiences);
        ArgumentException.ThrowIfNullOrEmpty(subject);
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        ArgumentException.ThrowIfNullOrEmpty(tokenId);

        if (expires <= issuedAt)
            throw new ArgumentException(
                TokenProfileClaims.ExpiresNotAfterIssuedMessage,
                nameof(expires)
            );

        SigningCredentials = signingCredentials;
        Issuer = issuer;
        Audiences = [.. audiences];
        Subject = subject;
        ClientId = clientId;
        TokenId = tokenId;
        IssuedAt = issuedAt;
        Expires = expires;
        NotBefore = issuedAt;
    }

    /// <summary>
    /// Gets the value of the <c>typ</c> header parameter. The default value is <c>at+jwt</c>.
    /// </summary>
    /// <exception cref="ArgumentException">The value is <see langword="null"/> or empty.</exception>
    public string TokenType
    {
        get;
        init
        {
            ArgumentException.ThrowIfNullOrEmpty(value);
            field = value;
        }
    } = JoseTokenTypes.AccessTokenJwt;

    /// <summary>
    /// Gets the credentials that sign the token.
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
    /// Gets the value of the <c>sub</c> claim.
    /// </summary>
    public string Subject { get; }

    /// <summary>
    /// Gets the value of the <c>client_id</c> claim.
    /// </summary>
    public string ClientId { get; }

    /// <summary>
    /// Gets the value of the <c>jti</c> claim.
    /// </summary>
    public string TokenId { get; }

    /// <summary>
    /// Gets the value of the <c>iat</c> claim.
    /// </summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>
    /// Gets the value of the <c>exp</c> claim.
    /// </summary>
    public DateTimeOffset Expires { get; }

    /// <summary>
    /// Gets the value of the <c>nbf</c> claim, or <see langword="null"/> for no <c>nbf</c> claim. The default value is
    /// the issue time, <see cref="IssuedAt"/>.
    /// </summary>
    public DateTimeOffset? NotBefore { get; init; }

    /// <summary>
    /// Gets the credentials that encrypt the token, which makes it a nested JWT, or <see langword="null"/> (the
    /// default) to leave it signed only.
    /// </summary>
    public JoseEncryptionCredentials? EncryptionCredentials { get; init; }

    /// <summary>
    /// Gets other parameters of the encryption header, or <see langword="null"/> (the default) for none, as
    /// <see cref="JwtIssuanceParameters.ExtraEncryptionHeaderClaims"/> takes them. The builder copies them, in their
    /// order, when they are set, so a later change to the caller's dictionary doesn't reach the token. The issuer
    /// ignores them when <see cref="EncryptionCredentials"/> is <see langword="null"/>.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ExtraEncryptionHeaderClaims
    {
        get;
        init => field = ClaimDictionaries.CopyInOrder(value);
    }

    /// <summary>
    /// Gets the scopes of the <c>scope</c> claim (<c>RFC 8693</c> §4.2), written separated by spaces, or
    /// <see langword="null"/> (the default) for no <c>scope</c> claim.
    /// </summary>
    public IReadOnlyCollection<string>? Scopes { get; init; }

    /// <summary>
    /// Gets the value of the <c>auth_time</c> claim, when the resource owner authenticated, or
    /// <see langword="null"/> (the default) for no <c>auth_time</c> claim.
    /// </summary>
    public DateTimeOffset? AuthenticationTime { get; init; }

    /// <summary>
    /// Gets the value of the <c>acr</c> claim, the authentication context class reference, or
    /// <see langword="null"/> (the default) for no <c>acr</c> claim.
    /// </summary>
    public string? AuthenticationContextClass { get; init; }

    /// <summary>
    /// Gets the values of the <c>amr</c> claim, the authentication methods references, or <see langword="null"/> (the
    /// default) for no <c>amr</c> claim.
    /// </summary>
    public IReadOnlyCollection<string>? AuthenticationMethods { get; init; }

    /// <summary>
    /// Gets the values of the <c>roles</c> claim, or <see langword="null"/> (the default) for no <c>roles</c> claim.
    /// </summary>
    public IReadOnlyCollection<string>? Roles { get; init; }

    /// <summary>
    /// Gets the values of the <c>groups</c> claim, or <see langword="null"/> (the default) for no <c>groups</c>
    /// claim.
    /// </summary>
    public IReadOnlyCollection<string>? Groups { get; init; }

    /// <summary>
    /// Gets the values of the <c>entitlements</c> claim, or <see langword="null"/> (the default) for no
    /// <c>entitlements</c> claim.
    /// </summary>
    public IReadOnlyCollection<string>? Entitlements { get; init; }

    /// <summary>
    /// Gets the subject's claims to write, such as the claims an OpenID provider's own claim mapping produces, or
    /// <see langword="null"/> (the default) for none, as <see cref="JwtIssuanceParameters.SubjectClaims"/> takes them:
    /// two claims of one type become one claim whose value is an array. The builder copies them when they are set.
    /// They must not hold a claim of a type that the builder writes, as <see cref="ExtraPayloadClaims"/> must not.
    /// </summary>
    /// <exception cref="ArgumentException">The value holds a null claim.</exception>
    public IReadOnlyCollection<Claim>? SubjectClaims
    {
        get;
        init
        {
            if (value is not null)
            {
                foreach (var claim in value)
                {
                    if (claim is null)
                        throw new ArgumentException(
                            "The subject claims hold a null claim.",
                            nameof(SubjectClaims)
                        );
                }

                field = value.ToImmutableArray();
            }
            else
            {
                field = null;
            }
        }
    }

    /// <summary>
    /// Gets other claims to write, such as <c>cnf</c>, or <see langword="null"/> (the default) for none; one replaces
    /// a claim of <see cref="SubjectClaims"/> of the same name. They must not hold a claim that this builder always
    /// writes, <c>iss</c>, <c>sub</c>, <c>aud</c>, <c>iat</c>, <c>exp</c>, <c>jti</c> or <c>client_id</c>, or a claim
    /// that a property which is set writes: <c>nbf</c> while <see cref="NotBefore"/> is set, <c>scope</c>,
    /// <c>auth_time</c>, <c>acr</c>, <c>amr</c>, <c>roles</c>, <c>groups</c> or <c>entitlements</c>.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ExtraPayloadClaims { get; init; }

    /// <summary>
    /// Builds the <see cref="JwtIssuanceParameters"/> of the access token.
    /// </summary>
    /// <returns>The parameters that issue the token with <c>IJwtIssuer</c>.</returns>
    /// <exception cref="InvalidOperationException">
    /// <see cref="NotBefore"/> is not before <see cref="Expires"/>, <see cref="Scopes"/> holds an empty scope or one
    /// with a space, <see cref="SubjectClaims"/> or <see cref="ExtraPayloadClaims"/> holds a claim that this builder
    /// writes (<c>nbf</c> only while <see cref="NotBefore"/> is set), or
    /// <see cref="JwtProfileBuilder.StatusListReference"/> is set and the claims hold a <c>status</c> claim.
    /// </exception>
    public override JwtIssuanceParameters Build()
    {
        if (NotBefore >= Expires)
            throw new InvalidOperationException("The token must expire after it becomes valid.");

        var issuerClaimNames = NotBefore is null ? IssuerClaimNames : IssuerAndNotBeforeClaimNames;

        var builderClaims = new Dictionary<string, object>(StringComparer.Ordinal);
        AddOptionalClaims(builderClaims);
        builderClaims[JoseClaimNames.Payload.Sub] = Subject;
        builderClaims[JoseClaimNames.Payload.ClientId] = ClientId;
        builderClaims[JoseClaimNames.Payload.Jti] = TokenId;

        ThrowIfSubjectClaimIsHeld(issuerClaimNames, builderClaims);

        var claims = TokenProfileClaims.CopyExtraClaims(ExtraPayloadClaims, issuerClaimNames);
        foreach (var (claimName, value) in builderClaims)
        {
            if (!claims.TryAdd(claimName, value))
                throw new InvalidOperationException(
                    $"The extra payload claims hold the '{claimName}' claim, which the builder writes."
                );
        }

        ThrowIfStatusClaimIsHeld(claims);

        return new JwtIssuanceParameters
        {
            TokenType = TokenType,
            EnsureTokenLifetime = false,
            SigningCredentials = SigningCredentials,
            AddKeyIdHeader = AddKeyIdHeader,
            IncludeCertificateChain = IncludeCertificateChain,
            ExtraSignatureHeaderClaims = ExtraSignatureHeaderClaims,
            StatusListReference = StatusListReference,
            EncryptionCredentials = EncryptionCredentials,
            ExtraEncryptionHeaderClaims = ExtraEncryptionHeaderClaims,
            Issuer = Issuer,
            Audiences = Audiences,
            IssuedAt = IssuedAt,
            NotBefore = NotBefore,
            Expires = Expires,
            SubjectClaims = SubjectClaims,
            ExtraPayloadClaims = claims,
        };
    }

    /// <summary>
    /// Refuses a subject claim of a type that the issuer or this builder writes, or a <c>status</c> claim while
    /// <see cref="JwtProfileBuilder.StatusListReference"/> is set.
    /// </summary>
    /// <param name="issuerClaimNames">The names of the claims that the issuer writes.</param>
    /// <param name="builderClaims">The claims this builder writes.</param>
    /// <exception cref="InvalidOperationException">
    /// <see cref="SubjectClaims"/> holds a claim of such a type.
    /// </exception>
    private void ThrowIfSubjectClaimIsHeld(
        ImmutableArray<string> issuerClaimNames,
        Dictionary<string, object> builderClaims
    )
    {
        if (SubjectClaims is null)
            return;

        foreach (var claim in SubjectClaims)
        {
            if (issuerClaimNames.Contains(claim.Type) || builderClaims.ContainsKey(claim.Type))
                throw new InvalidOperationException(
                    $"The subject claims hold the '{claim.Type}' claim, which the builder writes."
                );

            ThrowIfStatusClaimIsHeld(claim.Type);
        }
    }

    /// <summary>
    /// Writes the optional claims that are set into <paramref name="claims"/>.
    /// </summary>
    /// <param name="claims">The payload claims to write into.</param>
    /// <exception cref="InvalidOperationException">
    /// <see cref="Scopes"/> holds an empty scope or one with a space.
    /// </exception>
    private void AddOptionalClaims(Dictionary<string, object> claims)
    {
        if (Scopes is { Count: > 0 })
            claims[JoseClaimNames.Payload.Scope] = JoinScopes(Scopes);

        if (AuthenticationTime is { } authenticationTime)
            claims[JoseClaimNames.Payload.AuthTime] = authenticationTime.ToUnixTimeSeconds();

        if (!string.IsNullOrEmpty(AuthenticationContextClass))
            claims[JoseClaimNames.Payload.Acr] = AuthenticationContextClass;

        AddValues(claims, JoseClaimNames.Payload.Amr, AuthenticationMethods);
        AddValues(claims, JoseClaimNames.Payload.Roles, Roles);
        AddValues(claims, JoseClaimNames.Payload.Groups, Groups);
        AddValues(claims, JoseClaimNames.Payload.Entitlements, Entitlements);
    }

    /// <summary>
    /// Joins <paramref name="scopes"/> with spaces, as the <c>scope</c> claim does.
    /// </summary>
    /// <param name="scopes">The scopes to join.</param>
    /// <returns>The scopes separated by spaces.</returns>
    /// <exception cref="InvalidOperationException">A scope is empty or holds a space.</exception>
    private static string JoinScopes(IReadOnlyCollection<string> scopes)
    {
        foreach (var scope in scopes)
        {
            if (string.IsNullOrEmpty(scope) || scope.Contains(' ', StringComparison.Ordinal))
                throw new InvalidOperationException("A scope is empty or holds a space.");
        }

        return string.Join(' ', scopes);
    }

    /// <summary>
    /// Writes <paramref name="values"/> as a JSON array into <paramref name="claims"/> when it holds a value.
    /// </summary>
    /// <param name="claims">The payload claims to write into.</param>
    /// <param name="claimName">The name of the claim to write.</param>
    /// <param name="values">The values of the claim, or <see langword="null"/>.</param>
    private static void AddValues(
        Dictionary<string, object> claims,
        string claimName,
        IReadOnlyCollection<string>? values
    )
    {
        if (values is { Count: > 0 })
            claims[claimName] = (string[])[.. values];
    }
}
