// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the validation method of the OpenID Connect ID token profile (<c>OpenID Connect Core 1.0</c> section
/// 3.1.3.7) for <see cref="JwtValidationParameters"/>.
/// </summary>
// See ADR-1641 to ADR-1646.
[PublicAPI]
public static class IdTokenProfileExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Adds the requirements of an ID token that only <paramref name="issuer"/> and <paramref name="clientId"/>
        /// decide: see the overload with options for the optional ones.
        /// </summary>
        /// <param name="issuer">The issuer, the identifier of the OpenID Provider that the <c>iss</c> claim must
        /// name.</param>
        /// <param name="clientId">The <c>client_id</c> of the relying party that the <c>aud</c> claim must
        /// hold.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance, <paramref name="issuer"/> or
        /// <paramref name="clientId"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="issuer"/> or <paramref name="clientId"/> is empty, or
        /// <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateIdToken(string issuer, string clientId) =>
            parameters.ValidateIdToken(issuer, clientId, static _ => { });

        /// <summary>
        /// Adds the requirements of the OpenID Connect ID token profile (<c>OpenID Connect Core 1.0</c> section
        /// 3.1.3.7): the <c>typ</c> header, when present, is <c>JWT</c>; the <c>iss</c> claim is
        /// <paramref name="issuer"/>; the <c>aud</c> claim holds <paramref name="clientId"/> and no audience that is
        /// not in <see cref="ValidateIdTokenOptions.TrustedAudiences"/>; the <c>azp</c> claim, when present, is
        /// <paramref name="clientId"/>; the token has not expired and carries an <c>iat</c>; and the string claim
        /// <c>sub</c> is present. The options add the <c>nonce</c>, <c>auth_time</c>, <c>acr</c>, <c>at_hash</c> and
        /// <c>c_hash</c> checks. A token of another type, such as an access token, fails with
        /// <see cref="JwtValidationFailureCodes.InvalidTokenType"/>.
        /// </summary>
        /// <param name="issuer">The issuer, the identifier of the OpenID Provider that the <c>iss</c> claim must
        /// name.</param>
        /// <param name="clientId">The <c>client_id</c> of the relying party that the <c>aud</c> claim must
        /// hold.</param>
        /// <param name="configureOptions">The action that sets the optional values of the validation.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance, <paramref name="issuer"/>,
        /// <paramref name="clientId"/> or <paramref name="configureOptions"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="issuer"/> or <paramref name="clientId"/> is empty, an option is invalid, or
        /// <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateIdToken(
            string issuer,
            string clientId,
            Action<ValidateIdTokenOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentException.ThrowIfNullOrEmpty(issuer);
            ArgumentException.ThrowIfNullOrEmpty(clientId);
            TokenProfileArguments.ThrowIfNoSignatureAlgorithms(parameters);
            var options = CreateOptions(configureOptions);

            var tokenType = new TokenTypeRequirement([JoseTokenTypes.Jwt])
            {
                RequireTokenType = false,
            };
            string[] trustedAudiences = options.TrustedAudiences is { } others
                ? [clientId, .. others]
                : [clientId];
            var trustedAudience = new TrustedAudienceRequirement(trustedAudiences);
            var authorizedParty = new AuthorizedPartyRequirement(clientId);
            var subject = new RequiredClaimRequirement(JoseClaimNames.Payload.Sub)
            {
                ValueKind = JsonValueKind.String,
            };

            parameters
                .AddRequirement(tokenType)
                .ValidateIssuer(issuer)
                .ValidateAudience(clientId)
                .AddRequirement(trustedAudience)
                .AddRequirement(authorizedParty)
                .ValidateTokenLifeTime(static lifetime => lifetime.RequireIssuedAt = true)
                .AddRequirement(subject);

            AddOptionalRequirements(parameters, options);

            return parameters;
        }
    }

    /// <summary>
    /// Creates the <see cref="ValidateIdTokenOptions"/>, applies <paramref name="configureOptions"/>, replaces each
    /// collection it sets with a copy and checks the result.
    /// </summary>
    /// <param name="configureOptions">The action that sets the optional values of the validation.</param>
    /// <returns>The configured options.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="configureOptions"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">An option is empty, negative or inconsistent.</exception>
    private static ValidateIdTokenOptions CreateOptions(
        Action<ValidateIdTokenOptions> configureOptions
    )
    {
        ArgumentNullException.ThrowIfNull(configureOptions);

        var options = new ValidateIdTokenOptions();
        configureOptions(options);

        // Each collection option is read once, into the copy that the checks below see and the requirements are
        // built from, so a collection that changes between two reads can't reach a requirement unchecked.
        if (options.AcceptedAcrValues is { } givenAcrValues)
            options.AcceptedAcrValues = [.. givenAcrValues];

        if (options.TrustedAudiences is { } givenAudiences)
            options.TrustedAudiences = [.. givenAudiences];

        var error = options switch
        {
            { Nonce.Length: 0 } => "The nonce is empty.",
            { MaxAge: { } maxAge } when maxAge < TimeSpan.Zero => "The maximum age is negative.",
            { AcceptedAcrValues.Count: 0 } => "No acr value is accepted.",
            { AcceptedAcrValues: { } acrValues }
                when TokenProfileArguments.ContainsNullOrEmpty(acrValues) =>
                "An accepted acr value is null or empty.",
            { TrustedAudiences: { } audiences }
                when TokenProfileArguments.ContainsNullOrEmpty(audiences) =>
                "A trusted audience is null or empty.",
            { AccessToken.Length: 0 } => "The access token is empty.",
            { RequireAccessTokenHash: true, AccessToken: null } =>
                "An at_hash claim is required, but no access token is given.",
            { AuthorizationCode.Length: 0 } => "The authorization code is empty.",
            { RequireCodeHash: true, AuthorizationCode: null } =>
                "A c_hash claim is required, but no authorization code is given.",
            _ => null,
        };

        if (error is not null)
            throw new ArgumentException(error, nameof(configureOptions));

        return options;
    }

    /// <summary>
    /// Adds the requirements that <paramref name="options"/> asks for: the <c>nonce</c>, <c>auth_time</c>, <c>acr</c>,
    /// <c>at_hash</c> and <c>c_hash</c> checks.
    /// </summary>
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> to add the requirements to.</param>
    /// <param name="options">The checked options.</param>
    private static void AddOptionalRequirements(
        JwtValidationParameters parameters,
        ValidateIdTokenOptions options
    )
    {
        if (options.Nonce is { } nonce)
        {
            var nonceRequirement = new ClaimValueRequirement(
                JoseClaimNames.Payload.Nonce,
                usePayload: true,
                allowCollection: false,
                [nonce]
            )
            {
                FailureCode = JwtValidationFailureCodes.InvalidNonce,
            };
            parameters.AddRequirement(nonceRequirement);
        }

        if (options.MaxAge is { } maxAge)
        {
            var authenticationTime = new AuthenticationTimeRequirement(
                maxAge,
                parameters.ClockSkew
            );
            parameters.AddRequirement(authenticationTime);
        }

        if (options.AcceptedAcrValues is { } acceptedAcrValues)
        {
            var acrRequirement = new ClaimValueRequirement(
                JoseClaimNames.Payload.Acr,
                usePayload: true,
                allowCollection: false,
                acceptedAcrValues
            )
            {
                FailureCode = JwtValidationFailureCodes.InvalidAcr,
            };
            parameters.AddRequirement(acrRequirement);
        }

        if (options.AccessToken is { } accessToken)
        {
            var accessTokenHash = new TokenHashRequirement(
                JoseClaimNames.Payload.AtHash,
                accessToken,
                JwtValidationFailureCodes.InvalidAccessTokenHash
            )
            {
                RequireClaim = options.RequireAccessTokenHash,
            };
            parameters.AddRequirement(accessTokenHash);
        }

        if (options.AuthorizationCode is { } authorizationCode)
        {
            var codeHash = new TokenHashRequirement(
                JoseClaimNames.Payload.CHash,
                authorizationCode,
                JwtValidationFailureCodes.InvalidCodeHash
            )
            {
                RequireClaim = options.RequireCodeHash,
            };
            parameters.AddRequirement(codeHash);
        }
    }
}
