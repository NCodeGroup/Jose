// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Text;
using System.Text.Json;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Json;
using NCode.Jwt.Claims;
using NCode.Jwt.Telemetry;
using NCode.PropertyBag;
using NCode.Secrets;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Validation;

/// <summary>
/// Provides a default implementation for the <see cref="IJwtValidator"/> interface. Requirements on the
/// <see cref="JwtValidationParameters"/> are evaluated by the registered <see cref="IJwtValidationHandler"/>
/// strategies, which vote on a shared <see cref="JwtValidationContext"/>; the token is valid only when every
/// requirement succeeds and nothing fails.
/// </summary>
/// <remarks>
/// <para>
/// Only a signed JWT is accepted: a compact JWS, or a compact JWE whose <c>cty</c> is <c>JWT</c> enclosing a compact
/// JWS (a Nested JWT, <c>RFC 7519</c> §5.2). An unsecured JWS (<c>alg</c> <c>none</c>) is rejected because it proves
/// nothing about who produced it (<c>RFC 8725</c> §3.2), and so is a JWE that encloses no signature, because anyone
/// holding the recipient's public key can produce one. One level of nesting is supported: the enclosed token must be a
/// JWS. An encrypted token is accepted only when the parameters name its decryption keys, which are never inferred from
/// the keys that verify signatures.
/// </para>
/// <para>
/// The algorithms named by each header are checked against the parameters' algorithm lists before any cryptographic
/// operation, and a key is used only with the use and algorithm its metadata declares (<c>RFC 8725</c> §3.1). Both the
/// enclosing JWE and the enclosed JWS of a Nested JWT are validated (<c>RFC 8725</c> §3.3).
/// </para>
/// </remarks>
/// <param name="serviceProvider">An <see cref="IServiceProvider"/> that can be used to resolve services.</param>
/// <param name="timeProvider">A <see cref="TimeProvider"/> that can be used to get the current time.</param>
/// <param name="joseSerializer">An <see cref="IJoseSerializer"/> instance that provides the core <c>JOSE</c>
/// implementation.</param>
/// <param name="secretKeyCollectionProvider">An <see cref="ISecretKeyCollectionProvider"/> instance that provides
/// <see cref="SecretKey"/> instances.</param>
/// <param name="handlers">The registered <see cref="IJwtValidationHandler"/> strategies.</param>
/// <param name="claimsIdentityFactory">The <see cref="IClaimsIdentityFactory"/> that maps a payload to claims.</param>
/// <param name="algorithmCollectionProvider">An <see cref="IAlgorithmCollectionProvider"/> that provides the registered
/// algorithms, which tag each validation's telemetry.</param>
/// <param name="metrics">The <see cref="JwtMetrics"/> that record each validation's duration and span.</param>
internal sealed class DefaultJwtValidator(
    IServiceProvider serviceProvider,
    TimeProvider timeProvider,
    IJoseSerializer joseSerializer,
    ISecretKeyCollectionProvider secretKeyCollectionProvider,
    IEnumerable<IJwtValidationHandler> handlers,
    IClaimsIdentityFactory claimsIdentityFactory,
    IAlgorithmCollectionProvider algorithmCollectionProvider,
    JwtMetrics metrics
) : IJwtValidator
{
    private ValueTask<ClaimsIdentity> DefaultCreateClaimsIdentity(
        DecodedJwt decodedJwt,
        IPropertyBag propertyBag,
        string authenticationType,
        string nameClaimType,
        string roleClaimType,
        CancellationToken cancellationToken
    )
    {
        var claimsIdentity = ClaimsIdentityFactory.CreateClaimsIdentity(
            decodedJwt.Payload,
            authenticationType,
            nameClaimType,
            roleClaimType
        );
        return ValueTask.FromResult(claimsIdentity);
    }

    private IServiceProvider ServiceProvider { get; } = serviceProvider;
    private TimeProvider TimeProvider { get; } = timeProvider;
    private IJoseSerializer JoseSerializer { get; } = joseSerializer;
    private ISecretKeyCollectionProvider SecretKeyCollectionProvider { get; } =
        secretKeyCollectionProvider;
    private IReadOnlyCollection<IJwtValidationHandler> Handlers { get; } = OrderHandlers(handlers);
    private IClaimsIdentityFactory ClaimsIdentityFactory { get; } = claimsIdentityFactory;

    /// <summary>
    /// Gets the provider of the registered algorithms.
    /// </summary>
    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; } =
        algorithmCollectionProvider;

    /// <summary>
    /// Gets the metrics that record each validation's duration and span.
    /// </summary>
    private JwtMetrics Metrics { get; } = metrics;

    /// <inheritdoc />
    public ValueTask<JwtValidationResult> ValidateAsync(
        string token,
        JwtValidationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        // One check, and no extra state machine when nothing listens (ADR-1639).
        if (!Metrics.Validate.IsEnabled)
            return ValidateTokenAsync(token, parameters, cancellationToken);

        return ValidateMeasuredAsync(token, parameters, cancellationToken);
    }

    // A result that carries an OperationCanceledException after the caller's token is canceled is canceled, and any
    // other failed result is recorded by its failure code (ADR-1637 decision 4, ADR-1638 decision 3).
    /// <summary>
    /// Validates a JWT and records the validation's duration and span. The span starts inside this asynchronous
    /// method, so the caller's current activity is the same before and after the call.
    /// </summary>
    /// <param name="token">The token to validate.</param>
    /// <param name="parameters">The policy the token must satisfy.</param>
    /// <param name="cancellationToken">The token to cancel the validation.</param>
    /// <returns>The result of the validation.</returns>
    private async ValueTask<JwtValidationResult> ValidateMeasuredAsync(
        string token,
        JwtValidationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var algorithms = AlgorithmCollectionProvider.Collection;
        var algorithm = JwtMetrics.GetHeaderAlgorithmTag(JoseSerializer, algorithms, token);
        var measurement = Metrics.Validate.Start(algorithm);
        JwtValidationResult result;
        try
        {
            result = await ValidateTokenAsync(token, parameters, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            measurement.RecordException(exception, failureCode: null, cancellationToken);
            throw;
        }

        if (result.IsValid)
            measurement.RecordSuccess();
        else
            measurement.RecordException(result.Exception, result.FailureCode, cancellationToken);

        return result;
    }

    /// <summary>
    /// Validates a JWT: copies the parameters' requirements and reads their clock skew once, refuses a negative clock
    /// skew, a negative maximum age, a maximum lifetime of zero or less and a replay check without a required
    /// <c>exp</c> among them, decodes the token with the keys that clock skew keeps, runs every handler over the copied
    /// requirements, and reports any exception the decoding or a handler throws in the result.
    /// </summary>
    /// <param name="token">The token to validate.</param>
    /// <param name="parameters">The policy the token must satisfy.</param>
    /// <param name="cancellationToken">The token to cancel the validation.</param>
    /// <returns>The result of the validation.</returns>
    private async ValueTask<JwtValidationResult> ValidateTokenAsync(
        string token,
        JwtValidationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        // The requirements and the clock skew are read once, and the validation checks and applies only what it read,
        // so a callback that changes the parameters during it changes nothing it checked. See ADR-1687 decision 1.
        IReadOnlyCollection<IJwtValidationRequirement> requirements = [.. parameters.Requirements];
        var clockSkew = parameters.ClockSkew;
        var parameterFailure = CheckClockSkew(clockSkew, requirements)
            ?? CheckMaximums(requirements)
            ?? CheckReplayLifetime(requirements);
        if (parameterFailure is not null)
            throw new ArgumentException(parameterFailure, nameof(parameters));

        var propertyBag = parameters.PropertyBag.CreateChild();
        try
        {
            var joseToken = ParseCompact(token);

            DecodedJwt decodedJwt;
            if (joseToken.ProtectionType == JoseProtectionTypes.Jwe)
            {
                decodedJwt = await DecodeNestedAsync(
                        joseToken,
                        parameters,
                        clockSkew,
                        propertyBag,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            else
            {
                decodedJwt = await DecodeSignedAsync(
                        joseToken,
                        parameters,
                        clockSkew,
                        propertyBag,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }

            var context = new JwtValidationContext(
                decodedJwt.SigningKey,
                decodedJwt,
                requirements,
                propertyBag,
                ServiceProvider,
                TimeProvider
            );

            foreach (var handler in Handlers)
            {
                await handler.HandleAsync(context, cancellationToken).ConfigureAwait(false);
            }

            if (!context.HasSucceeded)
            {
                var failureReason = BuildFailureReason(context);
                var failureException = new JwtValidationException(failureReason)
                {
                    FailureCode = context.FailureCode ?? JwtValidationFailureCodes.InvalidToken,
                };
                return JwtValidationResult.Fail(parameters, propertyBag, token, failureException);
            }

            var createClaimsIdentity = parameters.CreateClaimsIdentityAsync
                ?? DefaultCreateClaimsIdentity;

            return JwtValidationResult.Success(
                parameters,
                propertyBag,
                decodedJwt,
                createClaimsIdentity
            );
        }
        catch (Exception exception)
        {
            return JwtValidationResult.Fail(parameters, propertyBag, token, exception);
        }
    }

    // A negative skew narrows every time bound and TimeSpan.MinValue overflows them, so it is refused before the token
    // is read, as the CWT validator refuses it. See ADR-1588 and ADR-1659 decision 1.
    /// <summary>
    /// Finds a negative clock skew: the parameters' own, or that of a <see cref="TokenLifetimeRequirement"/>,
    /// <see cref="CertificateLifetimeRequirement"/> or <see cref="AuthenticationTimeRequirement"/> among the
    /// requirements.
    /// </summary>
    /// <param name="clockSkew">The clock skew of the parameters.</param>
    /// <param name="requirements">The requirements of the validation.</param>
    /// <returns>The reason the parameters are refused, or <see langword="null"/> when no clock skew is
    /// negative.</returns>
    private static string? CheckClockSkew(
        TimeSpan clockSkew,
        IReadOnlyCollection<IJwtValidationRequirement> requirements
    )
    {
        var negative = clockSkew < TimeSpan.Zero;
        foreach (var requirement in requirements)
        {
            negative |= requirement switch
            {
                TokenLifetimeRequirement tokenLifetime => tokenLifetime.ClockSkew < TimeSpan.Zero,
                CertificateLifetimeRequirement certificateLifetime => certificateLifetime.ClockSkew
                    < TimeSpan.Zero,
                AuthenticationTimeRequirement authenticationTime => authenticationTime.ClockSkew
                    < TimeSpan.Zero,
                _ => false,
            };
        }

        return negative ? "The clock skew must not be negative." : null;
    }

    /// <summary>
    /// Finds an <see cref="AuthenticationTimeRequirement"/> whose <c>MaxAge</c> is negative, or a
    /// <see cref="TokenLifetimeRequirement"/> whose <c>MaxLifetime</c> is zero or less, among the requirements: each
    /// refuses every token.
    /// </summary>
    /// <param name="requirements">The requirements of the validation.</param>
    /// <returns>The reason the parameters are refused, or <see langword="null"/> when no maximum refuses every
    /// token.</returns>
    // See ADR-1671 decision 1.
    private static string? CheckMaximums(
        IReadOnlyCollection<IJwtValidationRequirement> requirements
    )
    {
        foreach (var requirement in requirements)
        {
            if (
                requirement is AuthenticationTimeRequirement { MaxAge: var maxAge }
                && maxAge < TimeSpan.Zero
            )
                return "The maximum age must not be negative.";

            if (
                requirement is TokenLifetimeRequirement { MaxLifetime: { } maxLifetime }
                && maxLifetime <= TimeSpan.Zero
            )
                return "The maximum lifetime must be positive.";
        }

        return null;
    }

    // Without exp a replay entry has no end. See ADR-1629 decision 8.
    /// <summary>
    /// Finds a replay check without a <see cref="TokenLifetimeRequirement"/> that requires <c>exp</c>, through
    /// <c>RequireExpirationTime</c> or <c>MaxLifetime</c>, among the requirements.
    /// </summary>
    /// <param name="requirements">The requirements of the validation.</param>
    /// <returns>The reason the parameters are refused, or <see langword="null"/> when they check no replay or require
    /// <c>exp</c>.</returns>
    private static string? CheckReplayLifetime(
        IReadOnlyCollection<IJwtValidationRequirement> requirements
    )
    {
        var checksReplay = false;
        var requiresExpiration = false;
        foreach (var requirement in requirements)
        {
            checksReplay |= requirement is TokenReplayRequirement;
            requiresExpiration |=
                requirement
                    is TokenLifetimeRequirement { RequireExpirationTime: true }
                        or TokenLifetimeRequirement { MaxLifetime: not null };
        }

        return checksReplay && !requiresExpiration
            ? "A token replay requirement needs a token lifetime requirement that requires 'exp'."
            : null;
    }

    // The status handler runs after every other handler but the replay handler, so a token another check refuses
    // fetches no list, and the replay handler runs last, so a refused or revoked token takes no entry. See ADR-1629
    // decision 7 and ADR-1651 decision 4.
    /// <summary>
    /// Orders the handlers so each <see cref="TokenStatusRequirementHandler"/> comes after every other one but the
    /// <see cref="TokenReplayRequirementHandler"/>, which comes last.
    /// </summary>
    /// <param name="handlers">The registered handlers, in registration order.</param>
    /// <returns>The handlers in the order the validator runs them.</returns>
    private static IReadOnlyCollection<IJwtValidationHandler> OrderHandlers(
        IEnumerable<IJwtValidationHandler> handlers
    )
    {
        List<IJwtValidationHandler> others = [];
        List<IJwtValidationHandler> status = [];
        List<IJwtValidationHandler> replay = [];
        foreach (var handler in handlers)
        {
            if (handler is TokenStatusRequirementHandler)
                status.Add(handler);
            else if (handler is TokenReplayRequirementHandler)
                replay.Add(handler);
            else
                others.Add(handler);
        }

        return [.. others, .. status, .. replay];
    }

    private JoseToken ParseCompact(string token)
    {
        var joseToken = JoseSerializer.Parse(token);

        // RFC 7519 §1: a JWT is always represented using the JWS or JWE Compact Serialization. The JSON serializations
        // can carry several signatures or recipients, each with its own algorithm, which a single header check cannot
        // vouch for.
        if (joseToken.SerializationFormat != JoseSerializationFormat.Compact)
            throw new JwtValidationException("A JWT must use the compact serialization.");

        return joseToken;
    }

    private async ValueTask<DecodedJwt> DecodeNestedAsync(
        JoseToken encryptedToken,
        JwtValidationParameters parameters,
        TimeSpan clockSkew,
        IPropertyBag propertyBag,
        CancellationToken cancellationToken
    )
    {
        var header = encryptedToken.Header;

        var keyManagementAlgorithm = EnsurePermitted(
            header,
            JoseClaimNames.Header.Alg,
            parameters.ValidKeyManagementAlgorithms,
            "key management"
        );

        EnsurePermitted(
            header,
            JoseClaimNames.Header.Enc,
            parameters.ValidContentEncryptionAlgorithms,
            "content encryption"
        );

        if (header.TryGetProperty(JoseClaimNames.Header.Zip, out _))
        {
            EnsurePermitted(
                header,
                JoseClaimNames.Header.Zip,
                parameters.ValidCompressionAlgorithms,
                "compression"
            );
        }

        if (
            !header.TryGetPropertyValue<string>(JoseClaimNames.Header.Cty, out var contentType)
            || !JoseTokenTypes.AreSame(contentType, JoseTokenTypes.Jwt)
        )
        {
            throw new JwtValidationException(
                "An encrypted JWT must be a Nested JWT whose 'cty' is 'JWT', enclosing a signed JWT."
            );
        }

        // The keys that decrypt a token and the keys that verify its signature belong to different parties (the
        // recipient and the signer), so an encrypted token is accepted only when the caller names its decryption keys.
        if (parameters.DecryptionKeys is not { } decryptionKeys)
        {
            throw new JwtValidationException(
                "An encrypted JWT is not accepted because no decryption keys were provided."
            );
        }

        var filteredDecryptionKeys = FilterKeys(
            decryptionKeys,
            SecretKeyUses.Encryption,
            keyManagementAlgorithm,
            clockSkew
        );
        var narrowedDecryptionKeys = NarrowByKeyId(header, filteredDecryptionKeys);
        var (enclosedToken, decryptionKey) = await DecryptAsync(
                encryptedToken,
                narrowedDecryptionKeys,
                cancellationToken
            )
            .ConfigureAwait(false);

        var signedToken = ParseCompact(enclosedToken);
        if (signedToken.ProtectionType != JoseProtectionTypes.Jws)
        {
            throw new JwtValidationException("A Nested JWT must enclose a signed JWT (a JWS).");
        }

        var decodedJwt = await DecodeSignedAsync(
                signedToken,
                parameters,
                clockSkew,
                propertyBag,
                cancellationToken
            )
            .ConfigureAwait(false);

        return new DecodedJwt(signedToken, decodedJwt.Payload, decodedJwt.SigningKey)
        {
            EncryptionHeader = header,
            DecryptionKey = decryptionKey,
        };
    }

    private async ValueTask<DecodedJwt> DecodeSignedAsync(
        JoseToken signedToken,
        JwtValidationParameters parameters,
        TimeSpan clockSkew,
        IPropertyBag propertyBag,
        CancellationToken cancellationToken
    )
    {
        var header = signedToken.Header;

        var signatureAlgorithm = EnsurePermitted(
            header,
            JoseClaimNames.Header.Alg,
            parameters.ValidSignatureAlgorithms,
            "signature"
        );

        // RFC 8725 §3.2: an unsecured JWS proves nothing about who produced it, so it is never consumed; no parameter
        // opts into it.
        if (
            string.Equals(
                signatureAlgorithm,
                AlgorithmCodes.DigitalSignature.None,
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            throw new JwtValidationException(
                "An unsecured JWT ('alg' of 'none') is never accepted."
            )
            {
                FailureCode = JwtValidationFailureCodes.AlgorithmNotPermitted,
            };
        }

        var validationKeys = await ResolveValidationKeysAsync(
                signedToken,
                parameters,
                propertyBag,
                cancellationToken
            )
            .ConfigureAwait(false);

        var filteredValidationKeys = FilterKeys(
            validationKeys,
            SecretKeyUses.Signature,
            signatureAlgorithm,
            clockSkew
        );
        var (payload, secretKey) = await DeserializePayloadAsync(
                signedToken,
                filteredValidationKeys,
                cancellationToken
            )
            .ConfigureAwait(false);

        return new DecodedJwt(signedToken, payload, secretKey);
    }

    // RFC 8725 §3.1: the algorithm a header names must be one the caller permits, and it is checked before the token is
    // used in any cryptographic operation.
    private static string EnsurePermitted(
        JsonElement header,
        string headerName,
        IReadOnlyCollection<string>? permittedAlgorithms,
        string algorithmKind
    )
    {
        if (
            !header.TryGetPropertyValue<string>(headerName, out var algorithm)
            || string.IsNullOrEmpty(algorithm)
        )
        {
            throw new JwtValidationException(
                $"The JWT header is missing the '{headerName}' parameter."
            );
        }

        if (permittedAlgorithms is not null && !IsPermitted(algorithm, permittedAlgorithms))
        {
            throw new JwtValidationException(
                $"The {algorithmKind} algorithm '{algorithm}' is not permitted."
            )
            {
                FailureCode = JwtValidationFailureCodes.AlgorithmNotPermitted,
            };
        }

        return algorithm;
    }

    /// <summary>
    /// Determines whether <paramref name="algorithm"/> is one of <paramref name="permittedAlgorithms"/>, compared
    /// ordinally.
    /// </summary>
    /// <param name="algorithm">The algorithm the header names.</param>
    /// <param name="permittedAlgorithms">The algorithms the caller permits.</param>
    /// <returns><see langword="true"/> when a permitted algorithm equals <paramref name="algorithm"/>; otherwise,
    /// <see langword="false"/>.</returns>
    private static bool IsPermitted(
        string algorithm,
        IReadOnlyCollection<string> permittedAlgorithms
    )
    {
        foreach (var permittedAlgorithm in permittedAlgorithms)
        {
            if (string.Equals(permittedAlgorithm, algorithm, StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Keeps the keys that may serve the token's use and algorithm and that haven't expired.
    /// </summary>
    /// <param name="secretKeys">The candidate keys.</param>
    /// <param name="use">The use the token needs of a key, signature or encryption.</param>
    /// <param name="algorithm">The algorithm the token's header names.</param>
    /// <param name="clockSkew">The clock skew allowed when a key's expiry is judged.</param>
    /// <returns>A new list, which the caller owns, of the keys whose metadata permits <paramref name="use"/> and
    /// <paramref name="algorithm"/> and that haven't expired, in the order of <paramref name="secretKeys"/>.</returns>
    // RFC 8725 §3.1: a key is used only for the use and with the algorithm its metadata declares; a key that declares
    // neither may serve any. A key verifies or decrypts only within its validity window, judged with the same clock
    // skew the token's own lifetime gets: an expired key is never tried, so a token it signed, or that was encrypted
    // to it, is refused once the key has expired, while a retired key still serves what it signed until then.
    // See ADR-1579 decision 4.
    private List<SecretKey> FilterKeys(
        IEnumerable<SecretKey> secretKeys,
        string use,
        string algorithm,
        TimeSpan clockSkew
    )
    {
        var utcNow = TimeProvider.GetUtcNow();
        var now = ClockSkewBounds.GetEarliestEnd(utcNow, clockSkew);
        List<SecretKey> filtered = secretKeys is IReadOnlyCollection<SecretKey> collection
            ? new(collection.Count)
            : [];
        foreach (var secretKey in secretKeys)
        {
            var metadata = secretKey.Metadata;
            if (
                !metadata.IsExpired(now)
                && (metadata.Use is null || metadata.Use == use)
                && (metadata.Algorithm is null || metadata.Algorithm == algorithm)
            )
            {
                filtered.Add(secretKey);
            }
        }

        return filtered;
    }

    /// <summary>
    /// Keeps the keys whose key identifier is the <c>kid</c> the token's header names.
    /// </summary>
    /// <param name="header">The token's header.</param>
    /// <param name="keys">The candidate keys.</param>
    /// <returns>A new list of the keys whose key identifier equals the header's <c>kid</c>, compared ordinally, in the
    /// order of <paramref name="keys"/>; or <paramref name="keys"/> itself when the header names no <c>kid</c> or no
    /// key's identifier equals it.</returns>
    // A remote key decrypts through a billed service call, so a header that names a held key costs one call
    // (ADR-1565 decision 7).
    private static IReadOnlyList<SecretKey> NarrowByKeyId(
        JsonElement header,
        IReadOnlyList<SecretKey> keys
    )
    {
        if (
            !header.TryGetPropertyValue<string>(JoseClaimNames.Header.Kid, out var keyId)
            || string.IsNullOrEmpty(keyId)
        )
        {
            return keys;
        }

        List<SecretKey>? named = null;
        foreach (var secretKey in keys)
        {
            if (string.Equals(secretKey.KeyId, keyId, StringComparison.Ordinal))
            {
                named ??= [];
                named.Add(secretKey);
            }
        }

        return named ?? keys;
    }

    private async ValueTask<IEnumerable<SecretKey>> ResolveValidationKeysAsync(
        JoseToken joseToken,
        JwtValidationParameters parameters,
        IPropertyBag propertyBag,
        CancellationToken cancellationToken
    )
    {
        if (parameters.ResolveValidationKeysAsync is { } resolve)
        {
            return await resolve(
                    joseToken,
                    propertyBag,
                    SecretKeyCollectionProvider,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }

        if (parameters.ValidationKeys is { } explicitKeys)
        {
            return explicitKeys;
        }

        return DefaultValidationKeyResolver.ResolveValidationKeys(
            joseToken.ProtectionType,
            joseToken.Header,
            SecretKeyCollectionProvider.Collection
        );
    }

    private static string BuildFailureReason(JwtValidationContext context)
    {
        if (context.FailureReasons.Count > 0)
            return string.Join(" ", context.FailureReasons);

        return "One or more token validation requirements were not satisfied.";
    }

    private ValueTask<(string Result, SecretKey SecretKey)> DecryptAsync(
        JoseToken encryptedToken,
        IEnumerable<SecretKey> decryptionKeys,
        CancellationToken cancellationToken
    ) =>
        TryEachKeyAsync(
            encryptedToken,
            decryptionKeys,
            JwtValidationFailureCodes.DecryptionFailed,
            (token, key, ct) => JoseSerializer.DecodeAsync(token, key, ct),
            cancellationToken
        );

    private ValueTask<(JsonElement Result, SecretKey SecretKey)> DeserializePayloadAsync(
        JoseToken signedToken,
        IEnumerable<SecretKey> validationKeys,
        CancellationToken cancellationToken
    ) =>
        TryEachKeyAsync(
            signedToken,
            validationKeys,
            JwtValidationFailureCodes.InvalidSignature,
            (token, key, ct) => JoseSerializer.DeserializeAsync<JsonElement>(token, key, ct),
            cancellationToken
        );

    private static async ValueTask<(T Result, SecretKey SecretKey)> TryEachKeyAsync<T>(
        JoseToken joseToken,
        IEnumerable<SecretKey> candidateKeys,
        string decodeFailureCode,
        Func<JoseToken, SecretKey, CancellationToken, ValueTask<T>> decode,
        CancellationToken cancellationToken
    )
    {
        StringBuilder? failures = null;

        foreach (var attemptedKey in candidateKeys)
        {
            try
            {
                var result = await decode(joseToken, attemptedKey, cancellationToken)
                    .ConfigureAwait(false);

                return (result, attemptedKey);
            }
            catch (Exception exception)
                when (exception is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                failures ??= new StringBuilder("Keys attempted:\n");
                failures.Append(attemptedKey).Append(": ");
                AppendExceptionTypes(failures, exception);
                failures.Append('\n');
            }
        }

        if (failures is null)
        {
            throw new JwtSecretKeyNotFoundException();
        }

        // The message names each key tried and its failure's exception types, never a failure's message, which can
        // quote the token or a key management service's response (ADR-1564 decision 6).
        throw new JwtDecodeException($"{JwtDecodeException.DefaultMessage}\n\n{failures}")
        {
            FailureCode = decodeFailureCode,
        };
    }

    /// <summary>
    /// Appends the full type name of <paramref name="exception"/> and of each exception in its
    /// <see cref="Exception.InnerException"/> chain, joined by <c> -&gt; </c>, and never a message.
    /// </summary>
    /// <param name="builder">The <see cref="StringBuilder"/> that receives the type names.</param>
    /// <param name="exception">The exception whose type names are appended.</param>
    private static void AppendExceptionTypes(StringBuilder builder, Exception exception)
    {
        var typeName = exception.GetType().FullName;
        builder.Append(typeName);
        for (var inner = exception.InnerException; inner is not null; inner = inner.InnerException)
        {
            var innerTypeName = inner.GetType().FullName;
            builder.Append(" -> ").Append(innerTypeName);
        }
    }
}
