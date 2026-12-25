// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the validation method of the JWT access token profile (<c>RFC 9068</c>) for
/// <see cref="JwtValidationParameters"/>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-access-tokens/"/>
// See ADR-1641 to ADR-1646.
[PublicAPI]
public static class AccessTokenProfileExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Adds the requirements of the JWT access token profile (<c>RFC 9068</c> section 4): the <c>typ</c> header is
        /// <c>at+jwt</c>, the <c>iss</c> claim is <paramref name="issuer"/>, the <c>aud</c> claim holds one of
        /// <paramref name="validAudiences"/>, the token has not expired and carries an <c>iat</c>, and the string claims
        /// <c>sub</c>, <c>client_id</c> and <c>jti</c> are present. A token of another type, such as an ID token, fails
        /// with <see cref="JwtValidationFailureCodes.InvalidTokenType"/>, and one without <c>sub</c>, <c>client_id</c>
        /// or <c>jti</c> fails with <see cref="JwtValidationFailureCodes.MissingRequiredClaim"/>.
        /// </summary>
        /// <param name="issuer">The issuer, the authorization server that the <c>iss</c> claim must name.</param>
        /// <param name="validAudiences">The identifiers of the resource server, any of which the <c>aud</c> claim may
        /// hold.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance, <paramref name="issuer"/> or
        /// <paramref name="validAudiences"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="issuer"/> is empty, <paramref name="validAudiences"/> is empty or holds an empty audience, or
        /// <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateAccessToken(
            string issuer,
            params IEnumerable<string> validAudiences
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentException.ThrowIfNullOrEmpty(issuer);
            var audiences = TokenProfileArguments.GetAudiences(validAudiences);
            TokenProfileArguments.ThrowIfNoSignatureAlgorithms(parameters);

            var subject = new RequiredClaimRequirement(JoseClaimNames.Payload.Sub)
            {
                ValueKind = JsonValueKind.String,
            };
            var clientId = new RequiredClaimRequirement(JoseClaimNames.Payload.ClientId)
            {
                ValueKind = JsonValueKind.String,
            };
            var tokenId = new RequiredClaimRequirement(JoseClaimNames.Payload.Jti)
            {
                ValueKind = JsonValueKind.String,
            };

            return parameters
                .ValidateTokenType(JoseTokenTypes.AccessTokenJwt)
                .ValidateIssuer(issuer)
                .ValidateAudience(audiences)
                .ValidateTokenLifetime(static options => options.RequireIssuedAt = true)
                .AddRequirement(subject)
                .AddRequirement(clientId)
                .AddRequirement(tokenId);
        }
    }
}
