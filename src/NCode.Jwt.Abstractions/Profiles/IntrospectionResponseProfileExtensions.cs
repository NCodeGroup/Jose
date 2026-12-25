// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the validation method of the JWT introspection response profile (<c>RFC 9701</c>) for
/// <see cref="JwtValidationParameters"/>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-access-tokens/"/>
// See ADR-1641 to ADR-1646.
[PublicAPI]
public static class IntrospectionResponseProfileExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Adds the requirements of the JWT introspection response profile (<c>RFC 9701</c> section 5): the <c>typ</c>
        /// header is <c>token-introspection+jwt</c>, the <c>iss</c> claim is <paramref name="issuer"/>, the <c>aud</c>
        /// claim holds one of <paramref name="validAudiences"/>, the response carries an <c>iat</c> and, when it has an
        /// <c>exp</c>, has not expired, and the <c>token_introspection</c> claim is a JSON object. A response of
        /// another type fails with <see cref="JwtValidationFailureCodes.InvalidTokenType"/>, one without
        /// <c>token_introspection</c> with <see cref="JwtValidationFailureCodes.MissingRequiredClaim"/>, and one whose
        /// <c>token_introspection</c> is not an object with <see cref="JwtValidationFailureCodes.InvalidClaim"/>.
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
        public JwtValidationParameters ValidateIntrospectionResponse(
            string issuer,
            params IEnumerable<string> validAudiences
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentException.ThrowIfNullOrEmpty(issuer);
            var audiences = TokenProfileArguments.GetAudiences(validAudiences);
            TokenProfileArguments.ThrowIfNoSignatureAlgorithms(parameters);

            var tokenIntrospection = new RequiredClaimRequirement(
                JoseClaimNames.Payload.TokenIntrospection
            )
            {
                ValueKind = JsonValueKind.Object,
            };

            return parameters
                .ValidateTokenType(JoseTokenTypes.TokenIntrospectionJwt)
                .ValidateIssuer(issuer)
                .ValidateAudience(audiences)
                .ValidateTokenLifetime(static options =>
                {
                    options.RequireExpirationTime = false;
                    options.RequireIssuedAt = true;
                })
                .AddRequirement(tokenIntrospection);
        }
    }
}
