// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jose.StatusLists;
using NCode.Jwt.Profiles;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Validation;

/// <summary>
/// Provides fluent extension methods for configuring <see cref="JwtValidationParameters"/>. Each method only constructs
/// a declarative <see cref="IJwtValidationRequirement"/> (or sets a data property) and appends it to
/// <see cref="JwtValidationParameters.Requirements"/>; the validation logic lives in the registered
/// <see cref="IJwtValidationHandler"/> strategies, so these helpers carry no logic and remain in the Abstractions
/// package.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
[PublicAPI]
public static class JwtValidationParametersExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Sets <see cref="JwtValidationParameters.ValidationKeys"/> to the specified <paramref name="secretKeys"/>.
        /// </summary>
        /// <param name="secretKeys">The collection of <c>SecretKey</c> instances to use for JSON Web Token (JWT)
        /// validation.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance or
        /// <paramref name="secretKeys"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="secretKeys"/> holds a <see langword="null"/>
        /// key.</exception>
        public JwtValidationParameters UseValidationKeys(IReadOnlyCollection<SecretKey> secretKeys)
        {
            ArgumentNullException.ThrowIfNull(parameters);

            parameters.ValidationKeys = ToKeyCollection(secretKeys);
            return parameters;
        }

        /// <summary>
        /// Sets <see cref="JwtValidationParameters.DecryptionKeys"/> to the specified <paramref name="secretKeys"/>.
        /// </summary>
        /// <param name="secretKeys">The collection of <c>SecretKey</c> instances that decrypt the enclosing JWE
        /// of a Nested JSON Web Token (JWT).</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance or
        /// <paramref name="secretKeys"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="secretKeys"/> holds a <see langword="null"/>
        /// key.</exception>
        public JwtValidationParameters UseDecryptionKeys(IReadOnlyCollection<SecretKey> secretKeys)
        {
            ArgumentNullException.ThrowIfNull(parameters);

            parameters.DecryptionKeys = ToKeyCollection(secretKeys);
            return parameters;
        }

        /// <summary>
        /// Adds the specified <paramref name="requirement"/> to <see cref="JwtValidationParameters.Requirements"/>.
        /// </summary>
        /// <param name="requirement">The <see cref="IJwtValidationRequirement"/> to add.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance or
        /// <paramref name="requirement"/> is <see langword="null"/>.</exception>
        public JwtValidationParameters AddRequirement(IJwtValidationRequirement requirement)
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentNullException.ThrowIfNull(requirement);

            parameters.Requirements.Add(requirement);
            return parameters;
        }

        /// <summary>
        /// Adds an <see cref="AssertionRequirement"/> that validates the token using the specified
        /// <paramref name="assertion"/>.
        /// </summary>
        /// <param name="assertion">The delegate that returns <c>true</c> when the token satisfies the
        /// requirement.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance or
        /// <paramref name="assertion"/> is <see langword="null"/>.</exception>
        public JwtValidationParameters RequireAssertion(
            Func<JwtValidationContext, CancellationToken, ValueTask<bool>> assertion
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentNullException.ThrowIfNull(assertion);

            var requirement = new AssertionRequirement(assertion);
            return parameters.AddRequirement(requirement);
        }

        /// <summary>
        /// Adds a <see cref="ClaimValueRequirement"/> that asserts the specified <paramref name="claimName"/> exists
        /// with any value from <paramref name="validValues"/>: a JSON string that is one of them, or, when
        /// <paramref name="allowCollection"/> is <c>true</c>, an array of strings that holds one. A value of any
        /// other JSON kind, such as a number or a boolean, fails whatever its text.
        /// </summary>
        /// <param name="claimName">The name of the claim to validate.</param>
        /// <param name="usePayload"><c>true</c> to check the payload claims, <c>false</c> to check the header
        /// claims.</param>
        /// <param name="allowCollection"><c>true</c> if the claim allows multiple values; <c>false</c> if the claim
        /// must be a single value.</param>
        /// <param name="validValues">The collection of allowable values for the claim.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance,
        /// <paramref name="claimName"/> or <paramref name="validValues"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="claimName"/> is empty, or
        /// <paramref name="validValues"/> is empty or holds a <see langword="null"/> value.</exception>
        public JwtValidationParameters ValidateClaim(
            string claimName,
            bool usePayload,
            bool allowCollection,
            IReadOnlyCollection<string> validValues
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentNullException.ThrowIfNull(validValues);

            var requirement = new ClaimValueRequirement(
                claimName,
                usePayload,
                allowCollection,
                validValues as IReadOnlyCollection<string> ?? [.. validValues]
            );
            return parameters.AddRequirement(requirement);
        }

        /// <summary>
        /// Adds a requirement that asserts the <c>iss</c> payload claim is any of the specified
        /// <paramref name="validIssuers"/>. The requirement fails with
        /// <see cref="JwtValidationFailureCodes.InvalidIssuer"/>.
        /// </summary>
        /// <param name="validIssuers">The collection of allowable values for the <c>iss</c> claim.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance or
        /// <paramref name="validIssuers"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="validIssuers"/> is empty or holds a
        /// <see langword="null"/> or empty issuer.</exception>
        public JwtValidationParameters ValidateIssuer(params IEnumerable<string> validIssuers)
        {
            ArgumentNullException.ThrowIfNull(parameters);
            var issuers = TokenProfileArguments.GetIssuers(validIssuers);

            var requirement = new ClaimValueRequirement(
                JoseClaimNames.Payload.Iss,
                usePayload: true,
                allowCollection: false,
                issuers
            )
            {
                FailureCode = JwtValidationFailureCodes.InvalidIssuer,
            };
            return parameters.AddRequirement(requirement);
        }

        /// <summary>
        /// Adds a requirement that asserts the <c>aud</c> payload claim is any of the specified
        /// <paramref name="validAudiences"/>. The requirement fails with
        /// <see cref="JwtValidationFailureCodes.InvalidAudience"/>.
        /// </summary>
        /// <param name="validAudiences">The collection of allowable values for the <c>aud</c> claim.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance or
        /// <paramref name="validAudiences"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="validAudiences"/> is empty or holds a
        /// <see langword="null"/> or empty audience.</exception>
        public JwtValidationParameters ValidateAudience(params IEnumerable<string> validAudiences)
        {
            ArgumentNullException.ThrowIfNull(parameters);
            var audiences = TokenProfileArguments.GetAudiences(validAudiences);

            var requirement = new ClaimValueRequirement(
                JoseClaimNames.Payload.Aud,
                usePayload: true,
                allowCollection: true,
                audiences
            )
            {
                FailureCode = JwtValidationFailureCodes.InvalidAudience,
            };
            return parameters.AddRequirement(requirement);
        }

        /// <summary>
        /// Adds a <see cref="TokenTypeRequirement"/> that asserts the <c>typ</c> JOSE header matches any of the
        /// specified <paramref name="validTokenTypes"/>.
        /// </summary>
        /// <param name="validTokenTypes">The collection of allowable values for the <c>typ</c> header.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance or
        /// <paramref name="validTokenTypes"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="validTokenTypes"/> is empty or holds a
        /// <see langword="null"/> or empty value.</exception>
        public JwtValidationParameters ValidateTokenType(params IEnumerable<string> validTokenTypes)
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentNullException.ThrowIfNull(validTokenTypes);

            var requirement = new TokenTypeRequirement(
                validTokenTypes as IReadOnlyCollection<string> ?? [.. validTokenTypes]
            );
            return parameters.AddRequirement(requirement);
        }

        /// <summary>
        /// Adds a <see cref="CertificateLifetimeRequirement"/> that, when the signing key is a certificate, asserts the
        /// certificate is active and non-expired (capturing the current
        /// <see cref="JwtValidationParameters.ClockSkew"/>).
        /// </summary>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance is
        /// <see langword="null"/>.</exception>
        public JwtValidationParameters ValidateCertificateLifetime()
        {
            ArgumentNullException.ThrowIfNull(parameters);

            var requirement = new CertificateLifetimeRequirement(parameters.ClockSkew);
            return parameters.AddRequirement(requirement);
        }

        /// <summary>
        /// Adds a <see cref="TokenLifetimeRequirement"/> that asserts the <c>nbf</c>, <c>iat</c>, and <c>exp</c> claims
        /// are valid (capturing the current <see cref="JwtValidationParameters.ClockSkew"/>).
        /// </summary>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance is
        /// <see langword="null"/>.</exception>
        public JwtValidationParameters ValidateTokenLifetime() =>
            parameters.ValidateTokenLifetime(static _ => { });

        /// <summary>
        /// Adds a <see cref="TokenLifetimeRequirement"/> that asserts the <c>nbf</c>, <c>iat</c>, and <c>exp</c> claims
        /// are valid (capturing the current <see cref="JwtValidationParameters.ClockSkew"/>).
        /// </summary>
        /// <param name="configureOptions">A callback to configure validation options.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance or
        /// <paramref name="configureOptions"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">The options set a
        /// <see cref="ValidateTokenLifetimeOptions.MaxLifetime"/> of zero or less.</exception>
        public JwtValidationParameters ValidateTokenLifetime(
            Action<ValidateTokenLifetimeOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentNullException.ThrowIfNull(configureOptions);

            // See ADR-1671 decision 2.
            var requirement = TokenProfileArguments.CreateLifetimeRequirement(
                configureOptions,
                nameof(configureOptions),
                parameters.ClockSkew
            );
            return parameters.AddRequirement(requirement);
        }

        /// <summary>
        /// Adds a <see cref="TokenReplayRequirement"/> that refuses a token presented before, keyed by its <c>iss</c> and
        /// <c>jti</c>. The parameters must also hold a <see cref="TokenLifetimeRequirement"/> that requires <c>exp</c>,
        /// such as the one <c>ValidateTokenLifetime()</c> adds.
        /// </summary>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance is
        /// <see langword="null"/>.</exception>
        public JwtValidationParameters ValidateTokenReplay()
        {
            ArgumentNullException.ThrowIfNull(parameters);

            var requirement = new TokenReplayRequirement();
            return parameters.AddRequirement(requirement);
        }

        /// <summary>
        /// Adds a <see cref="TokenReplayRequirement"/> that refuses a token presented before in one partition of the
        /// replay cache, such as a tenant, keyed by its <c>iss</c> and <c>jti</c>, so a token presented in another
        /// partition is not refused. The parameters must also hold a <see cref="TokenLifetimeRequirement"/> that
        /// requires <c>exp</c>, such as the one <c>ValidateTokenLifetime()</c> adds.
        /// </summary>
        /// <param name="partition">The partition of the replay cache that records the token.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance or
        /// <paramref name="partition"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="partition"/> is empty.</exception>
        public JwtValidationParameters ValidateTokenReplay(string partition)
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentException.ThrowIfNullOrEmpty(partition);

            var requirement = new TokenReplayRequirement { Partition = partition };
            return parameters.AddRequirement(requirement);
        }

        /// <summary>
        /// Adds a <see cref="ReplicatedClaimRequirement"/> for each of <c>iss</c>, <c>sub</c> and <c>aud</c>, the
        /// claims <c>RFC 7519</c> §10.4.1 registers as JWE header parameters, so a Nested JWT whose JWE header carries
        /// one that isn't identical to the payload's fails with
        /// <see cref="JwtValidationFailureCodes.InvalidReplicatedClaim"/>. Add a
        /// <see cref="ReplicatedClaimRequirement"/> with <c>AddRequirement</c> for another claim a JWE header
        /// replicates.
        /// </summary>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance is
        /// <see langword="null"/>.</exception>
        // See ADR-1710.
        public JwtValidationParameters ValidateReplicatedClaims()
        {
            ArgumentNullException.ThrowIfNull(parameters);

            var issuer = new ReplicatedClaimRequirement(JoseClaimNames.Payload.Iss);
            var subject = new ReplicatedClaimRequirement(JoseClaimNames.Payload.Sub);
            var audience = new ReplicatedClaimRequirement(JoseClaimNames.Payload.Aud);
            parameters.AddRequirement(issuer);
            parameters.AddRequirement(subject);
            return parameters.AddRequirement(audience);
        }

        /// <summary>
        /// Adds a <see cref="TokenStatusRequirement"/> that checks the token's status in the Token Status List its
        /// <c>status.status_list</c> claim references, which a caller-supplied resolver fetches. A token without the
        /// reference fails with <see cref="JwtValidationFailureCodes.InvalidStatusReference"/>, a resolver that
        /// cannot answer with <see cref="JwtValidationFailureCodes.StatusListUnavailable"/>, a list token that
        /// cannot be read with <see cref="JwtValidationFailureCodes.StatusListRejected"/>, an index past the list
        /// with <see cref="JwtValidationFailureCodes.StatusIndexOutOfRange"/>, and a status the requirement does not
        /// accept with <see cref="JwtValidationFailureCodes.TokenRevoked"/>,
        /// <see cref="JwtValidationFailureCodes.TokenSuspended"/> or
        /// <see cref="JwtValidationFailureCodes.TokenStatusRefused"/>. The requirement accepts
        /// <see cref="TokenStatuses.Valid"/> alone: construct <see cref="TokenStatusRequirement"/> and use
        /// <c>AddRequirement</c> to accept others.
        /// </summary>
        /// <param name="resolver">The resolver that fetches a status list token by its URI.</param>
        /// <param name="statusListTokenParameters">The validation parameters under which a status list token is read,
        /// with the status list token profile applied (<c>ValidateStatusListToken</c>).</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="JwtValidationParameters"/> instance,
        /// <paramref name="resolver"/> or <paramref name="statusListTokenParameters"/> is
        /// <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="statusListTokenParameters"/> has no status list token
        /// profile, or checks a status itself.</exception>
        [Experimental("NCJEXP0002")]
        public JwtValidationParameters ValidateTokenStatus(
            IStatusListTokenResolver resolver,
            JwtValidationParameters statusListTokenParameters
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);

            var requirement = new TokenStatusRequirement(resolver, statusListTokenParameters);
            return parameters.AddRequirement(requirement);
        }
    }

    /// <summary>
    /// Copies <paramref name="secretKeys"/> into an immutable array and checks that the copy holds no
    /// <see langword="null"/> key, so a change the caller makes to its collection afterward never reaches the
    /// parameters.
    /// </summary>
    /// <param name="secretKeys">The keys a builder was given.</param>
    /// <returns>The copy of the keys.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="secretKeys"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="secretKeys"/> holds a <see langword="null"/>
    /// key.</exception>
    // See ADR-1671 decision 2.
    private static ImmutableArray<SecretKey> ToKeyCollection(IEnumerable<SecretKey> secretKeys)
    {
        ArgumentNullException.ThrowIfNull(secretKeys);

        ImmutableArray<SecretKey> keys = [.. secretKeys];
        foreach (var key in keys)
        {
            if (key is null)
                throw new ArgumentException("A secret key is null.", nameof(secretKeys));
        }

        return keys;
    }
}
