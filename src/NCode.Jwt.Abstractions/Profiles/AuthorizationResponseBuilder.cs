// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Collections.Immutable;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Builds the <see cref="JwtEncodingParameters"/> of a JWT secured authorization response (JARM §2.1): the authorization
/// server as <c>iss</c>, the client as the sole <c>aud</c>, an <c>iat</c> and a short <c>exp</c>, beside the response
/// parameters it is given, such as <c>code</c> and <c>state</c>, or <c>error</c>. The token has the type <c>JWT</c>,
/// as JARM defines no other. Signed only, it is a signed response; with <see cref="EncryptionCredentials"/> it is
/// signed and then encrypted, a nested JWT.
/// </summary>
// See ADR-1641 decision 1, ADR-1643 decision 6 and ADR-1645.
[PublicAPI]
public sealed class AuthorizationResponseBuilder
{
    /// <summary>
    /// Gets the lifetime of a response when <see cref="Lifetime"/> is not set.
    /// </summary>
    private static TimeSpan DefaultLifetime { get; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets the names of the claims that this builder writes, which <see cref="ResponseParameters"/> must not hold.
    /// </summary>
    private static ImmutableArray<string> BuilderClaimNames { get; } =
    [
        JoseClaimNames.Payload.Iss,
        JoseClaimNames.Payload.Aud,
        JoseClaimNames.Payload.Iat,
        JoseClaimNames.Payload.Exp,
    ];

    /// <summary>
    /// Copies the response parameters and checks the copy.
    /// </summary>
    /// <param name="responseParameters">The parameters to copy.</param>
    /// <returns>The copy, which a later change to <paramref name="responseParameters"/> doesn't reach.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="responseParameters"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException"><paramref name="responseParameters"/> is empty, or holds an empty name, a
    /// <see langword="null"/> value, or a claim that this builder writes.</exception>
    private static FrozenDictionary<string, object> CopyParameters(
        IReadOnlyDictionary<string, object> responseParameters
    )
    {
        ArgumentNullException.ThrowIfNull(responseParameters);

        var copy = responseParameters.ToFrozenDictionary(StringComparer.Ordinal);
        if (copy.Count == 0)
            throw new ArgumentException(
                "No response parameter is given.",
                nameof(responseParameters)
            );

        foreach (var (name, value) in copy)
        {
            if (name.Length == 0)
                throw new ArgumentException(
                    "A response parameter name is empty.",
                    nameof(responseParameters)
                );

            if (value is null)
                throw new ArgumentException(
                    $"The response parameter '{name}' is null.",
                    nameof(responseParameters)
                );
        }

        foreach (var claimName in BuilderClaimNames)
        {
            if (copy.ContainsKey(claimName))
                throw new ArgumentException(
                    $"The response parameters hold the '{claimName}' claim, which the builder writes.",
                    nameof(responseParameters)
                );
        }

        return copy;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AuthorizationResponseBuilder"/> class with the credentials, the
    /// values of the claims that identify the authorization server and the client, and the response parameters.
    /// </summary>
    /// <param name="signingCredentials">The credentials that sign the response.</param>
    /// <param name="issuer">The value of the <c>iss</c> claim, the issuer identifier of the authorization
    /// server.</param>
    /// <param name="clientId">The value of the <c>aud</c> claim, the <c>client_id</c> of the client that the response
    /// is for.</param>
    /// <param name="issuedAt">The value of the <c>iat</c> claim, when the response is issued.</param>
    /// <param name="responseParameters">The authorization response parameters, such as <c>code</c> and <c>state</c>,
    /// or <c>error</c>, which the response carries as claims. At least one is needed. The builder copies them.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signingCredentials"/>, <paramref name="issuer"/>, <paramref name="clientId"/> or
    /// <paramref name="responseParameters"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="issuer"/> or <paramref name="clientId"/> is empty, or <paramref name="responseParameters"/> is
    /// empty, or holds an empty name, a <see langword="null"/> value or a claim that this builder writes
    /// (<c>iss</c>, <c>aud</c>, <c>iat</c> or <c>exp</c>).
    /// </exception>
    public AuthorizationResponseBuilder(
        JoseSigningCredentials signingCredentials,
        string issuer,
        string clientId,
        DateTimeOffset issuedAt,
        IReadOnlyDictionary<string, object> responseParameters
    )
    {
        ArgumentNullException.ThrowIfNull(signingCredentials);
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        ArgumentException.ThrowIfNullOrEmpty(clientId);

        SigningCredentials = signingCredentials;
        Issuer = issuer;
        ClientId = clientId;
        IssuedAt = issuedAt;
        ResponseParameters = CopyParameters(responseParameters);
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
    /// Gets the value of the <c>aud</c> claim.
    /// </summary>
    public string ClientId { get; }

    /// <summary>
    /// Gets the value of the <c>iat</c> claim.
    /// </summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>
    /// Gets the authorization response parameters that the response carries as claims, as the builder copied them.
    /// </summary>
    public FrozenDictionary<string, object> ResponseParameters { get; }

    /// <summary>
    /// Gets the time from <see cref="IssuedAt"/> to the <c>exp</c> claim, five minutes by default, within the ten
    /// minutes that JARM §2.1 recommends. It must be positive.
    /// </summary>
    public TimeSpan Lifetime { get; init; } = DefaultLifetime;

    /// <summary>
    /// Gets the credentials that encrypt the response, which makes it a nested JWT, or <see langword="null"/> (the
    /// default) to leave it signed only.
    /// </summary>
    public JoseEncryptionCredentials? EncryptionCredentials { get; init; }

    /// <summary>
    /// Builds the <see cref="JwtEncodingParameters"/> of the authorization response.
    /// </summary>
    /// <returns>The parameters that encode the response with <c>IJwtEncoder</c>.</returns>
    /// <exception cref="InvalidOperationException">
    /// <see cref="Lifetime"/> is not positive or runs past the largest time.
    /// </exception>
    public JwtEncodingParameters Build()
    {
        var expires = GetExpires();
        var claims = new Dictionary<string, object>(ResponseParameters, StringComparer.Ordinal);

        return new JwtEncodingParameters
        {
            TokenType = JoseTokenTypes.Jwt,
            EnsureTokenLifetime = false,
            SigningCredentials = SigningCredentials,
            EncryptionCredentials = EncryptionCredentials,
            Issuer = Issuer,
            Audience = ClientId,
            IssuedAt = IssuedAt,
            Expires = expires,
            ExtraPayloadClaims = claims,
        };
    }

    /// <summary>
    /// Computes the time the response expires.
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
            throw new InvalidOperationException("The response would expire past the largest time.");

        return IssuedAt + Lifetime;
    }
}
