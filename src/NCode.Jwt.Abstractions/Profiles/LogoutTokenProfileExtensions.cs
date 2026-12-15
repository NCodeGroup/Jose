// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the validation method of the logout token profile (<c>OpenID Connect Back-Channel Logout 1.0</c> §2.4 and
/// §2.6) for <see cref="JwtValidationParameters"/>.
/// </summary>
// See ADR-1641 to ADR-1646.
[PublicAPI]
public static class LogoutTokenProfileExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Adds the requirements of a logout token that only <paramref name="issuer"/> and
        /// <paramref name="clientId"/> decide: see the overload with options for the optional ones.
        /// </summary>
        /// <param name="issuer">The issuer, the OpenID Provider that the <c>iss</c> claim must name.</param>
        /// <param name="clientId">The <c>client_id</c> of the relying party that the <c>aud</c> claim must hold.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance, <paramref name="issuer"/> or
        /// <paramref name="clientId"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="issuer"/> or <paramref name="clientId"/> is empty, or
        /// <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateLogoutToken(string issuer, string clientId) =>
            parameters.ValidateLogoutToken(issuer, clientId, static _ => { });

        /// <summary>
        /// Adds the requirements of the logout token profile (<c>OpenID Connect Back-Channel Logout 1.0</c> §2.4 and
        /// §2.6): the <c>typ</c> header is <c>logout+jwt</c>, or is absent or <c>JWT</c> when
        /// <see cref="ValidateLogoutTokenOptions.AllowUntypedToken"/> is <see langword="true"/>, and any other type
        /// fails with <see cref="JwtValidationFailureCodes.InvalidTokenType"/>; the <c>iss</c> claim is
        /// <paramref name="issuer"/>; the <c>aud</c> claim holds <paramref name="clientId"/> and no audience that is not
        /// in <see cref="ValidateLogoutTokenOptions.TrustedAudiences"/>; the token carries an <c>iat</c> and an
        /// <c>exp</c> and has not expired; the string claim <c>jti</c> is present; the string claim <c>sub</c>, the
        /// string claim <c>sid</c> or both are present, or the token fails with
        /// <see cref="JwtValidationFailureCodes.MissingRequiredClaim"/>; the <c>events</c> claim holds the
        /// <c>http://schemas.openid.net/event/backchannel-logout</c> event, or the token fails with
        /// <see cref="JwtValidationFailureCodes.InvalidEvents"/>; and the token carries no <c>nonce</c> claim, or it
        /// fails with <see cref="JwtValidationFailureCodes.ProhibitedClaim"/>, so that a logout token is never taken for
        /// an ID token. The method adds no replay requirement and sets no key: the caller sets the provider's keys with
        /// <c>UseValidationKeys</c>, and adds <c>ValidateTokenReplay()</c> to refuse a token received before.
        /// </summary>
        /// <param name="issuer">The issuer, the OpenID Provider that the <c>iss</c> claim must name.</param>
        /// <param name="clientId">The <c>client_id</c> of the relying party that the <c>aud</c> claim must hold.</param>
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
        public JwtValidationParameters ValidateLogoutToken(
            string issuer,
            string clientId,
            Action<ValidateLogoutTokenOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentException.ThrowIfNullOrEmpty(issuer);
            ArgumentException.ThrowIfNullOrEmpty(clientId);
            TokenProfileArguments.ThrowIfNoSignatureAlgorithms(parameters);
            var options = CreateOptions(configureOptions);

            var tokenType = CreateTokenTypeRequirement(options.AllowUntypedToken);
            string[] trustedAudiences = options.TrustedAudiences is { } others
                ? [clientId, .. others]
                : [clientId];
            var trustedAudience = new TrustedAudienceRequirement(trustedAudiences);
            var tokenId = new RequiredClaimRequirement(JoseClaimNames.Payload.Jti)
            {
                ValueKind = JsonValueKind.String,
            };
            var subjectOrSession = new AnyRequiredClaimRequirement([
                JoseClaimNames.Payload.Sub,
                JoseClaimNames.Payload.Sid,
            ])
            {
                ValueKind = JsonValueKind.String,
            };
            var events = new SecurityEventsRequirement([SecurityEventTypes.BackChannelLogout]);
            var nonce = new ProhibitedClaimRequirement(JoseClaimNames.Payload.Nonce);

            return parameters
                .AddRequirement(tokenType)
                .ValidateIssuer(issuer)
                .ValidateAudience(clientId)
                .AddRequirement(trustedAudience)
                .ValidateTokenLifeTime(static lifetime => lifetime.RequireIssuedAt = true)
                .AddRequirement(tokenId)
                .AddRequirement(subjectOrSession)
                .AddRequirement(events)
                .AddRequirement(nonce);
        }
    }

    /// <summary>
    /// Creates the <see cref="ValidateLogoutTokenOptions"/>, applies <paramref name="configureOptions"/>, replaces
    /// each collection it sets with a copy and checks the result.
    /// </summary>
    /// <param name="configureOptions">The action that sets the optional values of the validation.</param>
    /// <returns>The configured options.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="configureOptions"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A trusted audience is null or empty.</exception>
    private static ValidateLogoutTokenOptions CreateOptions(
        Action<ValidateLogoutTokenOptions> configureOptions
    )
    {
        ArgumentNullException.ThrowIfNull(configureOptions);

        var options = new ValidateLogoutTokenOptions();
        configureOptions(options);

        // The trusted audiences are read once, into the copy that the check below sees and the requirement is built
        // from, so a collection that changes between two reads can't reach the requirement unchecked.
        if (options.TrustedAudiences is { } givenAudiences)
            options.TrustedAudiences = [.. givenAudiences];

        if (
            options.TrustedAudiences is { } audiences
            && TokenProfileArguments.ContainsNullOrEmpty(audiences)
        )
            throw new ArgumentException(
                "A trusted audience is null or empty.",
                nameof(configureOptions)
            );

        return options;
    }

    /// <summary>
    /// Creates the requirement on the <c>typ</c> header.
    /// </summary>
    /// <param name="allowUntypedToken"><see langword="true"/> to accept an untyped token, or one typed <c>JWT</c>,
    /// beside the <c>logout+jwt</c> type.</param>
    /// <returns>The <see cref="TokenTypeRequirement"/> for the logout token.</returns>
    // See ADR-1645 decisions 3 and 4.
    private static TokenTypeRequirement CreateTokenTypeRequirement(bool allowUntypedToken) =>
        allowUntypedToken
            ? new TokenTypeRequirement([JoseTokenTypes.LogoutJwt, JoseTokenTypes.Jwt])
            {
                RequireTokenType = false,
            }
            : new TokenTypeRequirement([JoseTokenTypes.LogoutJwt]);
}
