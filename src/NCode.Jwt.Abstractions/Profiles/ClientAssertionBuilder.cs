// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Builds the <see cref="JwtEncodingParameters"/> of a JWT client assertion (<c>RFC 7523</c> §2.2, as
/// <c>RFC 10070</c> updates it): a <c>typ</c> of <c>client-authentication+jwt</c>, the client as <c>iss</c> and
/// <c>sub</c>, the issuer identifier of the authorization server as the sole <c>aud</c>, a random <c>jti</c>, an
/// <c>nbf</c> equal to <c>iat</c> and a short <c>exp</c>. The client's private key makes a <c>private_key_jwt</c>
/// assertion, and a key made from its client secret, with an HMAC algorithm, makes a <c>client_secret_jwt</c> one.
/// </summary>
// See ADR-1641 decision 2 and ADR-1643 decision 6.
[PublicAPI]
public sealed class ClientAssertionBuilder
{
    /// <summary>
    /// The number of random bytes of a generated <c>jti</c>.
    /// </summary>
    private const int TokenIdSizeBytes = 16;

    /// <summary>
    /// Gets the lifetime of an assertion when <see cref="Lifetime"/> is not set.
    /// </summary>
    private static TimeSpan DefaultLifetime { get; } = TimeSpan.FromMinutes(1);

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
        JoseClaimNames.Payload.Jti,
    ];

    /// <summary>
    /// Creates a random <c>jti</c>.
    /// </summary>
    /// <returns>The base64url text, without padding, of <see cref="TokenIdSizeBytes"/> random bytes, which are not
    /// sensitive because the assertion publishes them.</returns>
    // See ADR-1557 decision 1, which puts builders over NCode.Buffers in an abstractions package, and ADR-1567,
    // which takes random bytes from BufferFactory.RentRandom.
    private static string CreateTokenId()
    {
        using var lease = BufferFactory.RentRandom(
            TokenIdSizeBytes,
            isSensitive: false,
            out Span<byte> bytes
        );
        return BinaryTextEncoding.EncodeToString(bytes, BinaryTextFormat.Base64UrlStrict);
    }

    /// <summary>
    /// Throws when <paramref name="claims"/> holds a claim that this builder writes, so that no extra claim replaces
    /// the client, the audience, the times or the <c>jti</c> of the assertion.
    /// </summary>
    /// <param name="claims">The copy of <see cref="ExtraPayloadClaims"/> that the assertion is built from.</param>
    /// <exception cref="InvalidOperationException"><paramref name="claims"/> holds a claim that this builder
    /// writes.</exception>
    private static void ThrowIfAnyBuilderClaim(Dictionary<string, object> claims)
    {
        foreach (var claimName in BuilderClaimNames)
        {
            if (claims.ContainsKey(claimName))
                throw new InvalidOperationException(
                    $"The extra payload claims hold the '{claimName}' claim, which the builder writes."
                );
        }
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="ClientAssertionBuilder"/> class with the credentials and the
    /// values of the claims that identify the client and the authorization server.
    /// </summary>
    /// <param name="signingCredentials">The credentials that sign the assertion.</param>
    /// <param name="clientId">The value of the <c>iss</c> and <c>sub</c> claims, the identifier of the client.</param>
    /// <param name="authorizationServerIssuer">The value of the <c>aud</c> claim, the issuer identifier of the
    /// authorization server that validates the assertion.</param>
    /// <param name="issuedAt">The value of the <c>iat</c> and <c>nbf</c> claims, when the assertion is issued.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signingCredentials"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="clientId"/> or <paramref name="authorizationServerIssuer"/> is <see langword="null"/> or empty.
    /// </exception>
    public ClientAssertionBuilder(
        JoseSigningCredentials signingCredentials,
        string clientId,
        string authorizationServerIssuer,
        DateTimeOffset issuedAt
    )
    {
        ArgumentNullException.ThrowIfNull(signingCredentials);
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        ArgumentException.ThrowIfNullOrEmpty(authorizationServerIssuer);

        SigningCredentials = signingCredentials;
        ClientId = clientId;
        AuthorizationServerIssuer = authorizationServerIssuer;
        IssuedAt = issuedAt;
    }

    /// <summary>
    /// Gets the credentials that sign the assertion.
    /// </summary>
    public JoseSigningCredentials SigningCredentials { get; }

    /// <summary>
    /// Gets the value of the <c>iss</c> and <c>sub</c> claims.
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
    /// Gets the time from <see cref="IssuedAt"/> to the <c>exp</c> claim, one minute by default. It must be positive,
    /// and an authorization server refuses an assertion that lasts longer than it accepts:
    /// <see cref="ValidateClientAssertionOptions.MaxLifetime"/> is ten minutes by default.
    /// </summary>
    public TimeSpan Lifetime { get; init; } = DefaultLifetime;

    /// <summary>
    /// Gets the value of the <c>jti</c> claim, or <see langword="null"/> (the default) to write 16 random bytes as
    /// base64url text, anew on each call to <see cref="Build"/>.
    /// </summary>
    public string? TokenId { get; init; }

    /// <summary>
    /// Gets the credentials that encrypt the assertion, which makes it a nested JWT, or <see langword="null"/> (the
    /// default) to leave it signed only.
    /// </summary>
    public JoseEncryptionCredentials? EncryptionCredentials { get; init; }

    /// <summary>
    /// Gets other claims to write, or <see langword="null"/> (the default) for none. They must not hold a claim that
    /// this builder writes: <c>iss</c>, <c>sub</c>, <c>aud</c>, <c>iat</c>, <c>nbf</c>, <c>exp</c> or <c>jti</c>.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ExtraPayloadClaims { get; init; }

    /// <summary>
    /// Builds the <see cref="JwtEncodingParameters"/> of the client assertion.
    /// </summary>
    /// <returns>The parameters that encode the assertion with <c>IJwtEncoder</c>.</returns>
    /// <exception cref="InvalidOperationException">
    /// <see cref="Lifetime"/> is not positive or runs past the largest time, <see cref="TokenId"/> is empty, or
    /// <see cref="ExtraPayloadClaims"/> holds a claim that this builder writes.
    /// </exception>
    public JwtEncodingParameters Build()
    {
        var expires = GetExpires();
        var tokenId = TokenId switch
        {
            null => CreateTokenId(),
            { Length: 0 } => throw new InvalidOperationException("The token identifier is empty."),
            { } value => value,
        };

        var claims = ExtraPayloadClaims is null
            ? new Dictionary<string, object>(StringComparer.Ordinal)
            : new Dictionary<string, object>(ExtraPayloadClaims, StringComparer.Ordinal);
        ThrowIfAnyBuilderClaim(claims);

        claims[JoseClaimNames.Payload.Sub] = ClientId;
        claims[JoseClaimNames.Payload.Jti] = tokenId;

        return new JwtEncodingParameters
        {
            TokenType = JoseTokenTypes.ClientAuthenticationJwt,
            SigningCredentials = SigningCredentials,
            EncryptionCredentials = EncryptionCredentials,
            Issuer = ClientId,
            Audience = AuthorizationServerIssuer,
            IssuedAt = IssuedAt,
            NotBefore = IssuedAt,
            Expires = expires,
            ExtraPayloadClaims = claims,
        };
    }

    /// <summary>
    /// Computes the time the assertion expires.
    /// </summary>
    /// <returns>The <see cref="IssuedAt"/> time plus the <see cref="Lifetime"/>.</returns>
    /// <exception cref="InvalidOperationException">
    /// <see cref="Lifetime"/> is not positive or runs past the largest time.
    /// </exception>
    private DateTimeOffset GetExpires()
    {
        if (Lifetime <= TimeSpan.Zero)
            throw new InvalidOperationException("The lifetime is not positive.");

        if (Lifetime > DateTimeOffset.MaxValue - IssuedAt)
            throw new InvalidOperationException(
                "The assertion would expire past the largest time."
            );

        return IssuedAt + Lifetime;
    }
}
