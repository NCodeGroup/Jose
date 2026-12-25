// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the validation method of the JWT secured authorization response profile (JARM, <c>OpenID FAPI JWT Secured
/// Authorization Response Mode for OAuth 2.0</c>) for <see cref="JwtValidationParameters"/>.
/// </summary>
/// <seealso href="/guides/secure-authorization-requests-and-responses/"/>
// See ADR-1641 to ADR-1646.
[PublicAPI]
public static class AuthorizationResponseProfileExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Adds the requirements of a JWT secured authorization response (JARM §2.1 and §2.4): the <c>typ</c> header,
        /// when present, is <c>JWT</c>, and any other type fails with
        /// <see cref="JwtValidationFailureCodes.InvalidTokenType"/>; the <c>iss</c> claim is
        /// <paramref name="issuer"/>, or the token fails with <see cref="JwtValidationFailureCodes.InvalidIssuer"/>;
        /// the <c>aud</c> claim holds <paramref name="clientId"/> and nothing else, or the token fails with
        /// <see cref="JwtValidationFailureCodes.InvalidAudience"/>; and the token has an <c>exp</c> claim, or it fails
        /// with <see cref="JwtValidationFailureCodes.InvalidLifetime"/>, and that time has not passed, or it fails
        /// with <see cref="JwtValidationFailureCodes.Expired"/>. An unsigned response fails with
        /// <see cref="JwtValidationFailureCodes.AlgorithmNotPermitted"/>. The method sets no key: the caller sets the
        /// authorization server's keys with <c>UseValidationKeys</c> and, for an encrypted response, its own
        /// decryption keys with <c>UseDecryptionKeys</c>. After a valid response, <c>GetCode()</c>, <c>GetState()</c>
        /// and <c>GetAuthorizationParameter</c> read its parameters, and the caller compares the <c>state</c> with
        /// the one it sent. The caller lists the signature algorithms too: an HMAC algorithm, such as <c>HS256</c>,
        /// verifies the response with a key the client shares with the authorization server, such as one made from
        /// its client secret (JARM §2.2), and whoever else holds that key can write a response, so the list holds one
        /// only for a confidential client whose secret only it and the server hold.
        /// </summary>
        /// <param name="issuer">The issuer identifier of the authorization server that issued the response, which the
        /// <c>iss</c> claim must name.</param>
        /// <param name="clientId">The <c>client_id</c> of the client that the response is for, which the <c>aud</c>
        /// claim must hold alone.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance, <paramref name="issuer"/> or
        /// <paramref name="clientId"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="issuer"/> or <paramref name="clientId"/> is empty, or
        /// <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateAuthorizationResponse(string issuer, string clientId)
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentException.ThrowIfNullOrEmpty(issuer);
            ArgumentException.ThrowIfNullOrEmpty(clientId);
            TokenProfileArguments.ThrowIfNoSignatureAlgorithms(parameters);

            // See ADR-1645 decision 3: JARM defines no typ.
            var tokenType = new TokenTypeRequirement([JoseTokenTypes.Jwt])
            {
                RequireTokenType = false,
            };
            // JARM §2.1 makes the aud claim the client_id of the client: the claim value requirement checks that aud
            // holds it, and this one that aud holds nothing else.
            var soleAudience = new TrustedAudienceRequirement([clientId]);

            return parameters
                .AddRequirement(tokenType)
                .ValidateIssuer(issuer)
                .ValidateAudience(clientId)
                .AddRequirement(soleAudience)
                .ValidateTokenLifetime();
        }
    }
}
