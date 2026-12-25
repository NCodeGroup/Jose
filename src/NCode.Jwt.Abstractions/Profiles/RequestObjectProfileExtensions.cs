// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the validation method of the request object profile (<c>RFC 9101</c> §4, §5 and §6.3) for
/// <see cref="JwtValidationParameters"/>.
/// </summary>
/// <seealso href="/guides/secure-authorization-requests-and-responses/"/>
// See ADR-1641 to ADR-1646.
[PublicAPI]
public static class RequestObjectProfileExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Adds the requirements of a request object that only <paramref name="clientId"/> and
        /// <paramref name="authorizationServerIssuer"/> decide: see the overload with options for the optional ones.
        /// </summary>
        /// <param name="clientId">The <c>client_id</c> of the authorization request, which the <c>iss</c> and
        /// <c>client_id</c> claims of the request object must both hold.</param>
        /// <param name="authorizationServerIssuer">The issuer identifier of the authorization server that validates
        /// the request object, which the <c>aud</c> claim must hold alone.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance, <paramref name="clientId"/> or
        /// <paramref name="authorizationServerIssuer"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="clientId"/> or <paramref name="authorizationServerIssuer"/> is empty, or
        /// <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateRequestObject(
            string clientId,
            string authorizationServerIssuer
        ) => parameters.ValidateRequestObject(clientId, authorizationServerIssuer, static _ => { });

        /// <summary>
        /// Adds the requirements of a request object: the <c>typ</c> header is <c>oauth-authz-req+jwt</c>, or is
        /// absent, <c>JWT</c> or <c>application/jwt</c> when
        /// <see cref="ValidateRequestObjectOptions.AllowUntypedToken"/> is <see langword="true"/>, and any other type
        /// fails with <see cref="JwtValidationFailureCodes.InvalidTokenType"/>; the <c>iss</c> claim is
        /// <paramref name="clientId"/>, or the token fails with <see cref="JwtValidationFailureCodes.InvalidIssuer"/>;
        /// the <c>client_id</c> claim is <paramref name="clientId"/> too, or the token fails with
        /// <see cref="JwtValidationFailureCodes.InvalidClientId"/>; the <c>aud</c> claim holds
        /// <paramref name="authorizationServerIssuer"/> and nothing else, or the token fails with
        /// <see cref="JwtValidationFailureCodes.InvalidAudience"/>; the <c>exp</c> claim, when present, has not
        /// passed, and it is required, with a lifetime no longer than
        /// <see cref="ValidateRequestObjectOptions.MaxLifetime"/>, when that is set; and the <c>request</c> and
        /// <c>request_uri</c> claims are absent, or the token fails with
        /// <see cref="JwtValidationFailureCodes.ProhibitedClaim"/>. An unsigned request object fails with
        /// <see cref="JwtValidationFailureCodes.AlgorithmNotPermitted"/>. The method adds no replay requirement and
        /// sets no key: the caller sets the client's keys with <c>UseValidationKeys</c>, its own decryption keys with
        /// <c>UseDecryptionKeys</c> for an encrypted request object, and adds <c>ValidateTokenReplay()</c> to make a
        /// request object count once. The caller lists the signature algorithms too: an HMAC algorithm, such as
        /// <c>HS256</c>, verifies the request object with a key the authorization server shares with the client, such
        /// as one made from its client secret (<c>OpenID Connect Core 1.0</c> §10.1), and whoever else holds that key
        /// can write a request object, so the list holds one only for a confidential client whose secret only it and
        /// the server hold.
        /// </summary>
        /// <param name="clientId">The <c>client_id</c> of the authorization request, which the <c>iss</c> and
        /// <c>client_id</c> claims of the request object must both hold.</param>
        /// <param name="authorizationServerIssuer">The issuer identifier of the authorization server that validates
        /// the request object, which the <c>aud</c> claim must hold alone.</param>
        /// <param name="configureOptions">The action that sets the optional values of the validation.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance, <paramref name="clientId"/>,
        /// <paramref name="authorizationServerIssuer"/> or <paramref name="configureOptions"/> is
        /// <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="clientId"/> or <paramref name="authorizationServerIssuer"/> is empty, an option is
        /// invalid, or <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateRequestObject(
            string clientId,
            string authorizationServerIssuer,
            Action<ValidateRequestObjectOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentException.ThrowIfNullOrEmpty(clientId);
            ArgumentException.ThrowIfNullOrEmpty(authorizationServerIssuer);
            TokenProfileArguments.ThrowIfNoSignatureAlgorithms(parameters);
            var options = CreateOptions(configureOptions);

            var tokenType = CreateTokenTypeRequirement(options.AllowUntypedToken);
            var clientIdClaim = new ClaimValueRequirement(
                JoseClaimNames.Payload.ClientId,
                usePayload: true,
                allowCollection: false,
                [clientId]
            )
            {
                FailureCode = JwtValidationFailureCodes.InvalidClientId,
            };
            // RFC 9101 §4 names the issuer identifier of the authorization server as the audience: the claim value
            // requirement checks that aud holds it, and this one that aud holds nothing else.
            var soleAudience = new TrustedAudienceRequirement([authorizationServerIssuer]);
            var maxLifetime = options.MaxLifetime;
            // RFC 9101 §4: a request object must not hold the request and request_uri parameters.
            var noRequest = new ProhibitedClaimRequirement(AuthorizationParameterNames.Request);
            var noRequestUri = new ProhibitedClaimRequirement(
                AuthorizationParameterNames.RequestUri
            );

            return parameters
                .AddRequirement(tokenType)
                .ValidateIssuer(clientId)
                .AddRequirement(clientIdClaim)
                .ValidateAudience(authorizationServerIssuer)
                .AddRequirement(soleAudience)
                .ValidateTokenLifetime(lifetime =>
                {
                    lifetime.RequireExpirationTime = false;
                    lifetime.MaxLifetime = maxLifetime;
                })
                .AddRequirement(noRequest)
                .AddRequirement(noRequestUri);
        }
    }

    /// <summary>
    /// Creates the <see cref="ValidateRequestObjectOptions"/>, applies <paramref name="configureOptions"/> and checks
    /// the result.
    /// </summary>
    /// <param name="configureOptions">The action that sets the optional values of the validation.</param>
    /// <returns>The configured options.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="configureOptions"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The maximum lifetime is not positive.</exception>
    private static ValidateRequestObjectOptions CreateOptions(
        Action<ValidateRequestObjectOptions> configureOptions
    )
    {
        ArgumentNullException.ThrowIfNull(configureOptions);

        var options = new ValidateRequestObjectOptions();
        configureOptions(options);

        if (options.MaxLifetime <= TimeSpan.Zero)
            throw new ArgumentException(
                "The maximum lifetime is not positive.",
                nameof(configureOptions)
            );

        return options;
    }

    /// <summary>
    /// Creates the requirement on the <c>typ</c> header.
    /// </summary>
    /// <param name="allowUntypedToken"><see langword="true"/> to accept an untyped request object, or one typed
    /// <c>JWT</c>, beside the <c>oauth-authz-req+jwt</c> type.</param>
    /// <returns>The <see cref="TokenTypeRequirement"/> for the request object.</returns>
    // See ADR-1645 decisions 3 and 4.
    private static TokenTypeRequirement CreateTokenTypeRequirement(bool allowUntypedToken) =>
        allowUntypedToken
            ? new TokenTypeRequirement([JoseTokenTypes.AuthorizationRequestJwt, JoseTokenTypes.Jwt])
            {
                RequireTokenType = false,
            }
            : new TokenTypeRequirement([JoseTokenTypes.AuthorizationRequestJwt]);
}
