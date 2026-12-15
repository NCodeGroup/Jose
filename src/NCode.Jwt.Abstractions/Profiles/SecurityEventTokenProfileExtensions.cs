// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the validation method of the security event token profile (<c>RFC 8417</c> §2) for
/// <see cref="JwtValidationParameters"/>.
/// </summary>
// See ADR-1641 to ADR-1646.
[PublicAPI]
public static class SecurityEventTokenProfileExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Adds the requirements of a security event token that only <paramref name="issuer"/> and
        /// <paramref name="audience"/> decide: see the overload with options for the optional ones.
        /// </summary>
        /// <param name="issuer">The issuer, the transmitter that the <c>iss</c> claim must name.</param>
        /// <param name="audience">The identifier of the receiver, which the <c>aud</c> claim must hold.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance, <paramref name="issuer"/> or
        /// <paramref name="audience"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="issuer"/> or <paramref name="audience"/> is empty, or
        /// <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateSecurityEventToken(string issuer, string audience) =>
            parameters.ValidateSecurityEventToken(issuer, audience, static _ => { });

        /// <summary>
        /// Adds the requirements of the security event token profile (<c>RFC 8417</c> §2): the <c>typ</c> header is
        /// <c>secevent+jwt</c>, and any other type fails with
        /// <see cref="JwtValidationFailureCodes.InvalidTokenType"/>; the <c>iss</c> claim is
        /// <paramref name="issuer"/>; the <c>aud</c> claim holds <paramref name="audience"/>; the token carries an
        /// <c>iat</c> and has not expired, when it carries an <c>exp</c>; the string claim <c>jti</c> is present; the
        /// <c>events</c> claim is a JSON object of event objects, each named once, that holds at least one event and
        /// each of <see cref="ValidateSecurityEventTokenOptions.RequiredEventTypes"/>, or the token fails with
        /// <see cref="JwtValidationFailureCodes.InvalidEvents"/>; and the token carries no <c>nonce</c> claim, or it
        /// fails with <see cref="JwtValidationFailureCodes.ProhibitedClaim"/>, so that a security event token is never
        /// taken for an ID token. The method adds no replay requirement and sets no key: the caller sets the
        /// transmitter's keys with <c>UseValidationKeys</c>, and adds <c>ValidateTokenReplay()</c> to refuse a token
        /// received before.
        /// </summary>
        /// <param name="issuer">The issuer, the transmitter that the <c>iss</c> claim must name.</param>
        /// <param name="audience">The identifier of the receiver, which the <c>aud</c> claim must hold.</param>
        /// <param name="configureOptions">The action that sets the optional values of the validation.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance, <paramref name="issuer"/>,
        /// <paramref name="audience"/> or <paramref name="configureOptions"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="issuer"/> or <paramref name="audience"/> is empty, an option is invalid, or
        /// <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateSecurityEventToken(
            string issuer,
            string audience,
            Action<ValidateSecurityEventTokenOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentException.ThrowIfNullOrEmpty(issuer);
            ArgumentException.ThrowIfNullOrEmpty(audience);
            TokenProfileArguments.ThrowIfNoSignatureAlgorithms(parameters);
            var options = CreateOptions(configureOptions);

            var tokenType = new TokenTypeRequirement([JoseTokenTypes.SecurityEventJwt]);
            var tokenId = new RequiredClaimRequirement(JoseClaimNames.Payload.Jti)
            {
                ValueKind = JsonValueKind.String,
            };
            var requiredEventTypes = options.RequiredEventTypes ?? [];
            var events = new SecurityEventsRequirement(requiredEventTypes);
            var nonce = new ProhibitedClaimRequirement(JoseClaimNames.Payload.Nonce);

            return parameters
                .AddRequirement(tokenType)
                .ValidateIssuer(issuer)
                .ValidateAudience(audience)
                .ValidateTokenLifeTime(static lifetime =>
                {
                    lifetime.RequireExpirationTime = false;
                    lifetime.RequireIssuedAt = true;
                })
                .AddRequirement(tokenId)
                .AddRequirement(events)
                .AddRequirement(nonce);
        }
    }

    /// <summary>
    /// Creates the <see cref="ValidateSecurityEventTokenOptions"/>, applies <paramref name="configureOptions"/>,
    /// replaces each collection it sets with a copy and checks the result.
    /// </summary>
    /// <param name="configureOptions">The action that sets the optional values of the validation.</param>
    /// <returns>The configured options.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="configureOptions"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A required event type is null or empty.</exception>
    private static ValidateSecurityEventTokenOptions CreateOptions(
        Action<ValidateSecurityEventTokenOptions> configureOptions
    )
    {
        ArgumentNullException.ThrowIfNull(configureOptions);

        var options = new ValidateSecurityEventTokenOptions();
        configureOptions(options);

        // The required event types are read once, into the copy that the check below sees and the requirement is
        // built from, so a collection that changes between two reads can't reach the requirement unchecked.
        if (options.RequiredEventTypes is { } givenEventTypes)
            options.RequiredEventTypes = [.. givenEventTypes];

        if (
            options.RequiredEventTypes is { } eventTypes
            && TokenProfileArguments.ContainsNullOrEmpty(eventTypes)
        )
            throw new ArgumentException(
                "A required event type is null or empty.",
                nameof(configureOptions)
            );

        return options;
    }
}
