// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the validation method of the JWT client assertion profile (<c>RFC 7523</c> §2.2 and §3, as
/// <c>RFC 10070</c> updates them, and <c>OpenID Connect Core 1.0</c> §9) for <see cref="JwtValidationParameters"/>.
/// </summary>
/// <seealso href="/guides/authenticate-clients-with-jwt-assertions/"/>
// See ADR-1641 to ADR-1646.
[PublicAPI]
public static class ClientAssertionProfileExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Adds the requirements of a JWT client assertion that only <paramref name="clientId"/> and
        /// <paramref name="authorizationServerIssuer"/> decide: see the overload with options for the optional ones.
        /// </summary>
        /// <param name="clientId">The identifier of the client that authenticates, which the <c>iss</c> and
        /// <c>sub</c> claims must both hold.</param>
        /// <param name="authorizationServerIssuer">The issuer identifier of the authorization server that validates
        /// the assertion, which the <c>aud</c> claim must hold alone.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance, <paramref name="clientId"/> or
        /// <paramref name="authorizationServerIssuer"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="clientId"/> or <paramref name="authorizationServerIssuer"/> is empty, or
        /// <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateClientAssertion(
            string clientId,
            string authorizationServerIssuer
        ) =>
            parameters.ValidateClientAssertion(clientId, authorizationServerIssuer, static _ =>
            { });

        /// <summary>
        /// Adds the requirements of a JWT client assertion, for a <c>private_key_jwt</c> or a
        /// <c>client_secret_jwt</c> client: the <c>typ</c> header is <c>client-authentication+jwt</c>, or is absent
        /// or <c>JWT</c> when <see cref="ValidateClientAssertionOptions.AllowUntypedToken"/> is
        /// <see langword="true"/>, and any other type fails with
        /// <see cref="JwtValidationFailureCodes.InvalidTokenType"/>; the <c>iss</c> claim is
        /// <paramref name="clientId"/>, or the token fails with <see cref="JwtValidationFailureCodes.InvalidIssuer"/>;
        /// the <c>sub</c> claim is <paramref name="clientId"/> too, or the token fails with
        /// <see cref="JwtValidationFailureCodes.InvalidSubject"/>; the <c>aud</c> claim holds
        /// <paramref name="authorizationServerIssuer"/> and nothing else, so the URL of the token endpoint is
        /// refused, or the token fails with <see cref="JwtValidationFailureCodes.InvalidAudience"/>; the token has an
        /// <c>exp</c> claim, has not expired and lasts no longer than
        /// <see cref="ValidateClientAssertionOptions.MaxLifetime"/>; and the string claim <c>jti</c> is present. The
        /// method adds no replay requirement and sets no key: the caller sets the client's keys with
        /// <c>UseValidationKeys</c>, and adds <c>ValidateTokenReplay()</c> to make an assertion count once.
        /// </summary>
        /// <param name="clientId">The identifier of the client that authenticates, which the <c>iss</c> and
        /// <c>sub</c> claims must both hold.</param>
        /// <param name="authorizationServerIssuer">The issuer identifier of the authorization server that validates
        /// the assertion, which the <c>aud</c> claim must hold alone.</param>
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
        public JwtValidationParameters ValidateClientAssertion(
            string clientId,
            string authorizationServerIssuer,
            Action<ValidateClientAssertionOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentException.ThrowIfNullOrEmpty(clientId);
            ArgumentException.ThrowIfNullOrEmpty(authorizationServerIssuer);
            TokenProfileArguments.ThrowIfNoSignatureAlgorithms(parameters);
            var options = CreateOptions(configureOptions);

            var tokenType = CreateTokenTypeRequirement(options.AllowUntypedToken);
            var subject = new ClaimValueRequirement(
                JoseClaimNames.Payload.Sub,
                usePayload: true,
                allowCollection: false,
                [clientId]
            )
            {
                FailureCode = JwtValidationFailureCodes.InvalidSubject,
            };
            // RFC 10070 has the issuer identifier be the audience's sole value: the claim value requirement checks
            // that aud holds it, and this one that aud holds nothing else.
            var soleAudience = new TrustedAudienceRequirement([authorizationServerIssuer]);
            var maxLifetime = options.MaxLifetime;
            var tokenId = new RequiredClaimRequirement(JoseClaimNames.Payload.Jti)
            {
                ValueKind = JsonValueKind.String,
            };

            return parameters
                .AddRequirement(tokenType)
                .ValidateIssuer(clientId)
                .AddRequirement(subject)
                .ValidateAudience(authorizationServerIssuer)
                .AddRequirement(soleAudience)
                .ValidateTokenLifetime(lifetime => lifetime.MaxLifetime = maxLifetime)
                .AddRequirement(tokenId);
        }
    }

    /// <summary>
    /// Creates the <see cref="ValidateClientAssertionOptions"/>, applies <paramref name="configureOptions"/> and
    /// checks the result.
    /// </summary>
    /// <param name="configureOptions">The action that sets the optional values of the validation.</param>
    /// <returns>The configured options.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="configureOptions"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The maximum lifetime is not positive.</exception>
    private static ValidateClientAssertionOptions CreateOptions(
        Action<ValidateClientAssertionOptions> configureOptions
    )
    {
        ArgumentNullException.ThrowIfNull(configureOptions);

        var options = new ValidateClientAssertionOptions();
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
    /// <param name="allowUntypedToken"><see langword="true"/> to accept an untyped assertion, or one typed
    /// <c>JWT</c>, beside the <c>client-authentication+jwt</c> type.</param>
    /// <returns>The <see cref="TokenTypeRequirement"/> for the client assertion.</returns>
    // See ADR-1645 decisions 3 and 4.
    private static TokenTypeRequirement CreateTokenTypeRequirement(bool allowUntypedToken) =>
        allowUntypedToken
            ? new TokenTypeRequirement([JoseTokenTypes.ClientAuthenticationJwt, JoseTokenTypes.Jwt])
            {
                RequireTokenType = false,
            }
            : new TokenTypeRequirement([JoseTokenTypes.ClientAuthenticationJwt]);
}
