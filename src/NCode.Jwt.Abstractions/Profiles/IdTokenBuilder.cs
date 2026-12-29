// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Security.Claims;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Builds the <see cref="JwtIssuanceParameters"/> of an OpenID Connect ID token (<c>OpenID Connect Core 1.0</c>
/// §2 and §3.1.3.6): the <c>iss</c>, <c>sub</c>, <c>aud</c>, <c>iat</c>, <c>nbf</c> and <c>exp</c> claims, the
/// optional claims that are set, and the <c>at_hash</c> and <c>c_hash</c> of the access token and authorization code
/// that are set.
/// </summary>
/// <seealso href="/guides/validate-id-tokens/"/>
// See ADR-1643 decision 6, ADR-1718 and ADR-1746.
[PublicAPI]
public sealed class IdTokenBuilder : JwtProfileBuilder
{
    /// <summary>
    /// The largest token hash, in bytes, that is computed on the stack.
    /// </summary>
    private const int MaxStackHashSizeBytes = 128;

    /// <summary>
    /// Gets the names of the claims that this builder writes or has a property for, which
    /// <see cref="SubjectClaims"/> and <see cref="ExtraPayloadClaims"/> must not hold.
    /// </summary>
    private static ImmutableArray<string> BuilderClaimNames { get; } =
    [
        JoseClaimNames.Payload.Iss,
        JoseClaimNames.Payload.Sub,
        JoseClaimNames.Payload.Aud,
        JoseClaimNames.Payload.Iat,
        JoseClaimNames.Payload.Nbf,
        JoseClaimNames.Payload.Exp,
        JoseClaimNames.Payload.Nonce,
        JoseClaimNames.Payload.AuthTime,
        JoseClaimNames.Payload.Acr,
        JoseClaimNames.Payload.Amr,
        JoseClaimNames.Payload.Azp,
        JoseClaimNames.Payload.Sid,
        JoseClaimNames.Payload.AtHash,
        JoseClaimNames.Payload.CHash,
    ];

    /// <summary>
    /// Initializes a new instance of the <see cref="IdTokenBuilder"/> class with the credentials and the claims that
    /// <c>OpenID Connect Core 1.0</c> §2 requires.
    /// </summary>
    /// <param name="signingCredentials">The credentials that sign the token.</param>
    /// <param name="issuer">The value of the <c>iss</c> claim, the OpenID Provider that issues the token.</param>
    /// <param name="clientId">The value of the <c>aud</c> claim, the <c>client_id</c> of the relying party.</param>
    /// <param name="subject">The value of the <c>sub</c> claim, the end-user the token identifies.</param>
    /// <param name="issuedAt">The value of the <c>iat</c> and <c>nbf</c> claims, when the token is issued.</param>
    /// <param name="expires">The value of the <c>exp</c> claim, when the token expires.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signingCredentials"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="issuer"/>, <paramref name="clientId"/> or <paramref name="subject"/> is
    /// <see langword="null"/> or empty, or <paramref name="expires"/> is not after <paramref name="issuedAt"/>.
    /// </exception>
    public IdTokenBuilder(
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
    /// Gets the credentials that sign the token, whose algorithm also picks the hash of <c>at_hash</c> and
    /// <c>c_hash</c>.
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
    /// Gets the value of the <c>nonce</c> claim, the <c>nonce</c> of the authentication request, or
    /// <see langword="null"/> (the default) for no <c>nonce</c> claim. Set it whenever the request carried one.
    /// </summary>
    public string? Nonce { get; init; }

    /// <summary>
    /// Gets the value of the <c>auth_time</c> claim, when the end-user authenticated, or <see langword="null"/> (the
    /// default) for no <c>auth_time</c> claim. Set it when the request carried <c>max_age</c> or asked for it.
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
    /// Gets the value of the <c>azp</c> claim, the authorized party, or <see langword="null"/> (the default) for no
    /// <c>azp</c> claim.
    /// </summary>
    public string? AuthorizedParty { get; init; }

    /// <summary>
    /// Gets the value of the <c>sid</c> claim, the session the token belongs to (<c>OpenID Connect Front-Channel
    /// Logout 1.0</c> §3 and <c>Back-Channel Logout 1.0</c> §2.1), or <see langword="null"/> (the default) for no
    /// <c>sid</c> claim.
    /// </summary>
    public string? SessionId { get; init; }

    /// <summary>
    /// Gets the access token issued beside the ID token, whose hash the builder writes as the <c>at_hash</c> claim,
    /// or <see langword="null"/> (the default) for no <c>at_hash</c> claim. It must be ASCII.
    /// </summary>
    public string? AccessToken { get; init; }

    /// <summary>
    /// Gets the authorization code issued beside the ID token, whose hash the builder writes as the <c>c_hash</c>
    /// claim, or <see langword="null"/> (the default) for no <c>c_hash</c> claim. It must be ASCII.
    /// </summary>
    public string? AuthorizationCode { get; init; }

    /// <summary>
    /// Gets the end-user's claims to write, such as the claims an OpenID provider's own claim mapping produces, or
    /// <see langword="null"/> (the default) for none, as <see cref="JwtIssuanceParameters.SubjectClaims"/> takes them:
    /// two claims of one type become one claim whose value is an array. The builder copies them when they are set.
    /// They must not hold a claim that this builder writes or has a property for, as
    /// <see cref="ExtraPayloadClaims"/> must not.
    /// </summary>
    /// <exception cref="ArgumentException">The value holds a null claim.</exception>
    public IReadOnlyCollection<Claim>? SubjectClaims
    {
        get;
        init => field = TokenProfileClaims.CopySubjectClaims(value, nameof(SubjectClaims));
    }

    /// <summary>
    /// Gets other claims to write, such as the end-user's <c>name</c> or <c>email</c>, or <see langword="null"/>
    /// (the default) for none; one replaces a claim of <see cref="SubjectClaims"/> of the same name. They must not
    /// hold a claim that this builder writes or has a property for, whether that property is set or not:
    /// <c>iss</c>, <c>sub</c>, <c>aud</c>, <c>iat</c>, <c>nbf</c>, <c>exp</c>, <c>nonce</c>, <c>auth_time</c>,
    /// <c>acr</c>, <c>amr</c>, <c>azp</c>, <c>sid</c>, <c>at_hash</c> or <c>c_hash</c>.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ExtraPayloadClaims { get; init; }

    /// <summary>
    /// Builds the <see cref="JwtIssuanceParameters"/> of the ID token.
    /// </summary>
    /// <returns>The parameters that issue the token with <c>IJwtIssuer</c>.</returns>
    /// <exception cref="InvalidOperationException">
    /// <see cref="SubjectClaims"/> or <see cref="ExtraPayloadClaims"/> holds a claim that this builder writes or has
    /// a property for, <see cref="AuthenticationMethods"/> holds an empty value, or
    /// <see cref="JwtProfileBuilder.StatusListReference"/> is set and the claims hold a <c>status</c> claim.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <see cref="AccessToken"/> or <see cref="AuthorizationCode"/> holds a character that is not ASCII.
    /// </exception>
    public override JwtIssuanceParameters Build()
    {
        ThrowIfSubjectClaimIsHeld();

        var claims = TokenProfileClaims.CopyExtraClaims(ExtraPayloadClaims, BuilderClaimNames);

        claims[JoseClaimNames.Payload.Sub] = Subject;
        AddOptionalClaims(claims);
        AddTokenHashes(claims);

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
            ExtraEncryptionHeaderClaims = ExtraEncryptionHeaderClaims,
            Issuer = Issuer,
            Audiences = [ClientId],
            IssuedAt = IssuedAt,
            NotBefore = IssuedAt,
            Expires = Expires,
            SubjectClaims = SubjectClaims,
            ExtraPayloadClaims = claims,
        };
    }

    /// <summary>
    /// Refuses a subject claim of a type that this builder writes or has a property for, or a <c>status</c> claim
    /// while <see cref="JwtProfileBuilder.StatusListReference"/> is set.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// <see cref="SubjectClaims"/> holds a claim of such a type.
    /// </exception>
    // See ADR-1746 decision 3.
    private void ThrowIfSubjectClaimIsHeld()
    {
        if (SubjectClaims is null)
            return;

        foreach (var claim in SubjectClaims)
        {
            if (BuilderClaimNames.Contains(claim.Type))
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
    /// <see cref="AuthenticationMethods"/> holds an empty value.
    /// </exception>
    private void AddOptionalClaims(Dictionary<string, object> claims)
    {
        if (!string.IsNullOrEmpty(Nonce))
            claims[JoseClaimNames.Payload.Nonce] = Nonce;

        if (AuthenticationTime is { } authenticationTime)
            claims[JoseClaimNames.Payload.AuthTime] = authenticationTime.ToUnixTimeSeconds();

        if (!string.IsNullOrEmpty(AuthenticationContextClass))
            claims[JoseClaimNames.Payload.Acr] = AuthenticationContextClass;

        if (AuthenticationMethods is { Count: > 0 })
        {
            if (TokenProfileArguments.ContainsNullOrEmpty(AuthenticationMethods))
                throw new InvalidOperationException("An authentication method is empty.");

            claims[JoseClaimNames.Payload.Amr] = (string[])[.. AuthenticationMethods];
        }

        if (!string.IsNullOrEmpty(AuthorizedParty))
            claims[JoseClaimNames.Payload.Azp] = AuthorizedParty;

        if (!string.IsNullOrEmpty(SessionId))
            claims[JoseClaimNames.Payload.Sid] = SessionId;
    }

    /// <summary>
    /// Writes the <c>at_hash</c> and <c>c_hash</c> claims of the access token and authorization code that are set
    /// into <paramref name="claims"/>, with the hash function of the signing algorithm and key.
    /// </summary>
    /// <param name="claims">The payload claims to write into.</param>
    /// <exception cref="ArgumentException">A value holds a character that is not ASCII.</exception>
    // OpenID Connect Core 1.0 §3.1.3.6 and §3.3.2.11.
    private void AddTokenHashes(Dictionary<string, object> claims)
    {
        if (string.IsNullOrEmpty(AccessToken) && string.IsNullOrEmpty(AuthorizationCode))
            return;

        var hashFunction = SigningCredentials.SignatureAlgorithm.GetTokenHashFunction(
            SigningCredentials.SecretKey,
            out var hashSizeBytes
        );
        Span<byte> hashBuffer =
            hashSizeBytes <= MaxStackHashSizeBytes
                ? stackalloc byte[hashSizeBytes]
                : new byte[hashSizeBytes];

        if (!string.IsNullOrEmpty(AccessToken))
            claims[JoseClaimNames.Payload.AtHash] = TokenHash.Compute(
                hashFunction,
                AccessToken,
                hashBuffer
            );

        if (!string.IsNullOrEmpty(AuthorizationCode))
            claims[JoseClaimNames.Payload.CHash] = TokenHash.Compute(
                hashFunction,
                AuthorizationCode,
                hashBuffer
            );
    }
}
