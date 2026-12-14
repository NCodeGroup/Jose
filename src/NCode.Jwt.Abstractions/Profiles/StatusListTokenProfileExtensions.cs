// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the validation method of the JWT status list token profile (draft-ietf-oauth-status-list-21 §5.1) for
/// <see cref="JwtValidationParameters"/>.
/// </summary>
// See ADR-1650 decision 6 and ADR-1651 decision 3.
[PublicAPI]
public static class StatusListTokenProfileExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Adds the requirements of the JWT status list token profile (draft-ietf-oauth-status-list-21 §5.1), and
        /// requires an <c>exp</c> claim: see
        /// <see cref="ValidateStatusListToken(JwtValidationParameters, Action{ValidateTokenLifeTimeOptions}, IEnumerable{string})"/>
        /// to relax that.
        /// </summary>
        /// <param name="validIssuers">The issuers, any of which the <c>iss</c> claim may name.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance or <paramref name="validIssuers"/> is
        /// <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="validIssuers"/> is empty or holds an empty issuer, or
        /// <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateStatusListToken(
            params IEnumerable<string> validIssuers
        ) => parameters.ValidateStatusListToken(static _ => { }, validIssuers);

        /// <summary>
        /// Adds the requirements of the JWT status list token profile (draft-ietf-oauth-status-list-21 §5.1), the
        /// rules that hold for every status list, so one set of parameters serves them all: the <c>typ</c> header is
        /// <c>statuslist+jwt</c> (<see cref="JwtValidationFailureCodes.InvalidTokenType"/>), the <c>iss</c> claim is
        /// one of <paramref name="validIssuers"/> (<see cref="JwtValidationFailureCodes.InvalidIssuer"/>), the token
        /// carries an <c>iat</c> and, by default, an <c>exp</c> and has not expired
        /// (<see cref="JwtValidationFailureCodes.InvalidLifetime"/> and
        /// <see cref="JwtValidationFailureCodes.Expired"/>), the <c>sub</c> claim is a string and the
        /// <c>status_list</c> claim is a JSON object (<see cref="JwtValidationFailureCodes.MissingRequiredClaim"/>
        /// or <see cref="JwtValidationFailureCodes.InvalidClaim"/>), and a <see cref="StatusListTokenRequirement"/>
        /// checks the <c>bits</c>, <c>lst</c> and <c>ttl</c> (<see cref="JwtValidationFailureCodes.InvalidStatusList"/>
        /// or <see cref="JwtValidationFailureCodes.InvalidClaim"/>). The profile doesn't compare <c>sub</c> with a
        /// URI: the status list token reader does, with each read's URI.
        /// </summary>
        /// <param name="configureLifetime">A callback that configures the lifetime options, such as turning
        /// <see cref="ValidateTokenLifeTimeOptions.RequireExpirationTime"/> off or setting
        /// <see cref="ValidateTokenLifeTimeOptions.MaxLifetime"/>; <see cref="ValidateTokenLifeTimeOptions.RequireIssuedAt"/>
        /// stays on.</param>
        /// <param name="validIssuers">The issuers, any of which the <c>iss</c> claim may name.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">
        /// The <see cref="JwtValidationParameters"/> instance, <paramref name="configureLifetime"/> or
        /// <paramref name="validIssuers"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="validIssuers"/> is empty or holds an empty issuer,
        /// <paramref name="configureLifetime"/> sets a <see cref="ValidateTokenLifeTimeOptions.MaxLifetime"/> of zero
        /// or less, or <see cref="JwtValidationParameters.ValidSignatureAlgorithms"/> states no algorithm.
        /// </exception>
        public JwtValidationParameters ValidateStatusListToken(
            Action<ValidateTokenLifeTimeOptions> configureLifetime,
            params IEnumerable<string> validIssuers
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentNullException.ThrowIfNull(configureLifetime);
            var issuers = TokenProfileArguments.GetIssuers(validIssuers);
            TokenProfileArguments.ThrowIfNoSignatureAlgorithms(parameters);
            var lifetime = CreateLifetimeOptions(configureLifetime);

            var subject = new RequiredClaimRequirement(JoseClaimNames.Payload.Sub)
            {
                ValueKind = JsonValueKind.String,
            };
            var statusList = new RequiredClaimRequirement(JoseClaimNames.Payload.StatusList)
            {
                ValueKind = JsonValueKind.Object,
            };
            var statusListToken = new StatusListTokenRequirement();

            return parameters
                .ValidateTokenType(JoseTokenTypes.StatusListJwt)
                .ValidateIssuer(issuers)
                .ValidateTokenLifeTime(options =>
                {
                    options.RequireExpirationTime = lifetime.RequireExpirationTime;
                    options.MaxLifetime = lifetime.MaxLifetime;
                    options.RequireNotBefore = lifetime.RequireNotBefore;
                    options.RequireIssuedAt = true;
                })
                .AddRequirement(subject)
                .AddRequirement(statusList)
                .AddRequirement(statusListToken);
        }
    }

    /// <summary>
    /// Creates the <see cref="ValidateTokenLifeTimeOptions"/> and applies <paramref name="configureLifetime"/> to
    /// them, refusing a maximum lifetime of zero or less before the profile adds a requirement.
    /// </summary>
    /// <param name="configureLifetime">The callback that configures the lifetime options.</param>
    /// <returns>The configured options.</returns>
    /// <exception cref="ArgumentException">The options set a
    /// <see cref="ValidateTokenLifeTimeOptions.MaxLifetime"/> of zero or less.</exception>
    // See ADR-1671 decision 2.
    private static ValidateTokenLifeTimeOptions CreateLifetimeOptions(
        Action<ValidateTokenLifeTimeOptions> configureLifetime
    )
    {
        var lifetime = new ValidateTokenLifeTimeOptions();
        configureLifetime(lifetime);

        if (lifetime.MaxLifetime <= TimeSpan.Zero)
            throw new ArgumentException(
                "The maximum lifetime must be positive.",
                nameof(configureLifetime)
            );

        return lifetime;
    }
}
