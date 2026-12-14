// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Claims;
using NCode.Cwt.Telemetry;
using NCode.Cwt.Tokens;
using NCode.Jose.Time;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Validation;

/// <summary>
/// Provides the default implementation of <see cref="ICwtValidator"/>. The validation order is fixed: the parameters,
/// the CWT tag, the optional encryption layer, the keys, the COSE verification, the token type, the countersignatures
/// the policy names, then the claims, which are read from verified content alone, and last the token's status when the
/// parameters check one.
/// </summary>
// See ADR-1410 and ADR-1670 decision 5.
internal class DefaultCwtValidator(
    ICoseSerializer serializer,
    TimeProvider timeProvider,
    ICoseAlgorithmCatalog algorithmCatalog,
    CwtMetrics metrics
) : ICwtValidator
{
    private ICoseSerializer Serializer { get; } = serializer;
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Gets the registered COSE algorithms.
    /// </summary>
    private ICoseAlgorithmCatalog AlgorithmCatalog { get; } = algorithmCatalog;

    /// <summary>
    /// Gets the <see cref="CwtMetrics"/> that records each validation's duration and span.
    /// </summary>
    private CwtMetrics Metrics { get; } = metrics;

    /// <inheritdoc />
    // One check, and no extra state machine when nothing listens (ADR-1639).
    public ValueTask<CwtValidationResult> ValidateAsync(
        ReadOnlyMemory<byte> token,
        CwtValidationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        if (!Metrics.Validate.IsEnabled)
            return ValidateTokenAsync(token, parameters, cancellationToken);

        return ValidateMeasuredAsync(token, parameters, cancellationToken);
    }

    // A rejected token is recorded by its result's failure code (ADR-1637 decision 4, ADR-1638 decision 3).
    /// <summary>
    /// Validates a token and records the validation's duration and span inside this asynchronous method, so the
    /// caller's current activity is unchanged.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">What the validator accepts.</param>
    /// <param name="cancellationToken">A token to cancel the operation.</param>
    /// <returns>The result of the validation.</returns>
    private async ValueTask<CwtValidationResult> ValidateMeasuredAsync(
        ReadOnlyMemory<byte> token,
        CwtValidationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var algorithm = GetAlgorithmTag(token, parameters);
        var measurement = Metrics.Validate.Start(algorithm);
        CwtValidationResult result;
        try
        {
            result = await ValidateTokenAsync(token, parameters, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = CwtMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        if (result.IsValid)
            measurement.RecordSuccess();
        else
            measurement.RecordFailure(result.FailureCode);

        return result;
    }

    /// <summary>
    /// Gets the attribute value for the algorithm of a token's outermost layer, or <see cref="CwtMetrics.Other"/>.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The parameters, or <see langword="null"/>.</param>
    /// <returns>The registered algorithm's name, or <see cref="CwtMetrics.Other"/>.</returns>
    private string GetAlgorithmTag(ReadOnlyMemory<byte> token, CwtValidationParameters? parameters)
    {
        var untaggedMessageType = parameters?.UntaggedMessageType;
        CoseMessageInfo info;
        try
        {
            var message = CwtTagging.RemoveTag(token);
            info = Serializer.Inspect(message, untaggedMessageType);
        }
        catch (Exception)
        {
            // A token that doesn't parse names no algorithm; the validation reports why.
            return CwtMetrics.Other;
        }

        return CwtMetrics.GetHeaderAlgorithmTag(AlgorithmCatalog, info.ProtectedHeaders);
    }

    /// <summary>
    /// Validates a token: checks the parameters, then reads the token in the fixed order this class gives, and reports
    /// a rejected token by its failure code in the result.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">What the validator accepts.</param>
    /// <param name="cancellationToken">A token to cancel the operation.</param>
    /// <returns>The result of the validation.</returns>
    private async ValueTask<CwtValidationResult> ValidateTokenAsync(
        ReadOnlyMemory<byte> token,
        CwtValidationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        CheckParameters(parameters);
        var countersignaturePolicy = ReadCountersignaturePolicy(parameters);

        try
        {
            return await ValidateCoreAsync(
                    token,
                    parameters,
                    countersignaturePolicy,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (CoseException exception)
        {
            return CwtValidationResult.Fail(exception.FailureCode, exception.Message);
        }
    }

    /// <summary>
    /// Validates a token whose parameters were checked, in the fixed order this class gives.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">What the validator accepts.</param>
    /// <param name="countersignaturePolicy">The checked copy of the countersignature policy, or
    /// <see langword="null"/> to check no countersignature.</param>
    /// <param name="cancellationToken">A token to cancel the operation.</param>
    /// <returns>The result of the validation.</returns>
    /// <exception cref="CoseException">The token is malformed or fails its COSE verification.</exception>
    private async ValueTask<CwtValidationResult> ValidateCoreAsync(
        ReadOnlyMemory<byte> token,
        CwtValidationParameters parameters,
        CwtCountersignaturePolicy? countersignaturePolicy,
        CancellationToken cancellationToken
    )
    {
        var message = CwtTagging.RemoveTag(token);
        var info = Serializer.Inspect(message, parameters.UntaggedMessageType);

        CoseVerifiedMessage? decryption = null;
        var isEncrypted = info.MessageType is CoseMessageType.Encrypt0 or CoseMessageType.Encrypt;
        if (isEncrypted)
        {
            if (parameters.DecryptionKeys is not { } decryptionKeys)
                return CwtValidationResult.Fail(
                    CwtValidationFailureCodes.InvalidToken,
                    "An encrypted CWT is not accepted because no decryption keys were provided."
                );

            var decryptionParameters = new CoseDecryptionParameters
            {
                ValidAlgorithms = parameters.ValidContentEncryptionAlgorithms,
                Keys = decryptionKeys,
                ValidKeyDistributionAlgorithms = parameters.ValidKeyDistributionAlgorithms,
                UnderstoodCriticalHeaders = parameters.UnderstoodCriticalHeaders,
                UntaggedMessageType = parameters.UntaggedMessageType,
                ClockSkew = parameters.ClockSkew,
            };
            decryption = Serializer.Decrypt(message, decryptionParameters);
            message = decryption.Content;

            // The enclosed message must authenticate the issuer: an encryption layer does not.
            try
            {
                info = Serializer.Inspect(message, null);
            }
            catch (CoseException)
            {
                return CwtValidationResult.Fail(
                    CwtValidationFailureCodes.InvalidToken,
                    "The encrypted CWT does not enclose a signed or authenticated message."
                );
            }

            if (info.MessageType is CoseMessageType.Encrypt0 or CoseMessageType.Encrypt)
                return CwtValidationResult.Fail(
                    CwtValidationFailureCodes.InvalidToken,
                    "The encrypted CWT does not enclose a signed or authenticated message."
                );
        }

        // A certificate chain policy alone is a key source; see ADR-1654.
        IReadOnlyCollection<SecretKey> keys = parameters.ValidationKeys ?? [];
        if (parameters.ValidationKeys is null && parameters.ResolveValidationKeysAsync is not null)
            keys = await ResolveKeysAsync(parameters, info, cancellationToken)
                .ConfigureAwait(false);

        var understood = parameters.UnderstoodCriticalHeaders;
        if (parameters.TokenType is not null)
            understood = [.. understood, new CoseLabel(CoseHeaderLabels.Type)];

        var verificationParameters = new CoseVerificationParameters
        {
            ValidAlgorithms = parameters.ValidAlgorithms,
            Keys = keys,
            ValidKeyDistributionAlgorithms = parameters.ValidKeyDistributionAlgorithms,
            ExternalAad = parameters.ExternalAad,
            UnderstoodCriticalHeaders = understood,
            ClockSkew = parameters.ClockSkew,
            UntaggedMessageType = isEncrypted ? null : parameters.UntaggedMessageType,
            CertificateChainPolicy = parameters.CertificateChainPolicy,
        };
        var verified = Serializer.Verify(message, verificationParameters);

        if (
            parameters.TokenType is { } tokenType
            && !(
                verified.ProtectedHeaders.TryGetValue(CoseHeaderLabels.Type, out var typeValue)
                && typeValue.TryGetTextString(out var declaredType)
                && string.Equals(declaredType, tokenType, StringComparison.Ordinal)
            )
        )
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.InvalidTokenType,
                "The token does not declare the expected type."
            );

        IReadOnlyList<CoseCountersignatureResult> countersignatures = [];
        if (countersignaturePolicy is not null)
        {
            var countersignatureParameters = CreateCountersignatureParameters(
                countersignaturePolicy,
                parameters,
                verificationParameters.UntaggedMessageType
            );
            countersignatures = VerifyCountersignatures(
                message,
                countersignaturePolicy.StandaloneCountersignatures,
                countersignatureParameters
            );
            if (!HasVerifiedBodyCountersignature(countersignatures))
                return CwtValidationResult.Fail(
                    CwtValidationFailureCodes.InvalidCountersignature,
                    "No countersignature of the token verifies with a key of the countersignature policy."
                );
        }

        IReadOnlyDictionary<CoseLabel, CoseValue> claimMap;
        try
        {
            claimMap = Serializer.DecodeMap(verified.Content);
        }
        catch (CoseException)
        {
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.InvalidToken,
                "The CWT claims set is not a valid CBOR map."
            );
        }

        var claims = CwtClaimsReader.Read(claimMap, Serializer);

        if (claims.Issuer is not { } issuer || !ContainsOrdinal(parameters.ValidIssuers, issuer))
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.InvalidIssuer,
                "The issuer of the token is not accepted."
            );

        if (CheckAudience(claims, parameters) is { } audienceFailure)
            return audienceFailure;

        if (CheckLifetime(claims, parameters) is { } lifetimeFailure)
            return lifetimeFailure;

        foreach (var required in parameters.RequiredClaims)
        {
            if (!claims.Claims.ContainsKey(required))
                return CwtValidationResult.Fail(
                    CwtValidationFailureCodes.MissingClaim,
                    $"The token does not carry the required claim '{required}'."
                );
        }

        // See ADR-1666 decision 2: the status is checked last, so a token that fails its own rules fetches no list.
        if (parameters.TokenStatusCheck is { } tokenStatusCheck)
        {
            var statusFailure = await CwtTokenStatusChecker
                .CheckAsync(this, claims, tokenStatusCheck, cancellationToken)
                .ConfigureAwait(false);
            if (statusFailure is not null)
                return statusFailure;
        }

        // With no policy, the result keeps its shared empty list and copies nothing.
        if (countersignaturePolicy is null)
            return CwtValidationResult.Success(claims, verified, decryption);

        return CwtValidationResult.Success(claims, verified, decryption, countersignatures);
    }

    /// <summary>
    /// Refuses validation parameters that state no usable policy, before the token is read.
    /// </summary>
    /// <param name="parameters">What the validator accepts.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="parameters"/>, its valid algorithms or its valid issuers are <see langword="null"/>, or a
    /// collection of the countersignature policy of the token status check's parameters is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// No valid algorithm or issuer is named, or a valid issuer is empty; no validation keys, callback that resolves
    /// them or certificate chain policy is given; the certificate chain policy breaks the rule of
    /// <see cref="CoseCertificateChainPolicy.ThrowIfUnsafe"/>; the clock skew is negative; the maximum lifetime is not
    /// positive; valid audiences are given and none is named; decryption keys are given with no valid content
    /// encryption algorithm; or the parameters of the token status check, or their countersignature policy, break one
    /// of these rules.
    /// </exception>
    private void CheckParameters(CwtValidationParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentNullException.ThrowIfNull(parameters.ValidAlgorithms);
        ArgumentNullException.ThrowIfNull(parameters.ValidIssuers);

        if (parameters.ValidAlgorithms.Count == 0)
            throw new ArgumentException(
                "At least one valid algorithm must be named.",
                nameof(parameters)
            );

        if (parameters.ValidIssuers.Count == 0)
            throw new ArgumentException(
                "At least one valid issuer must be named, and none may be empty.",
                nameof(parameters)
            );

        foreach (var validIssuer in parameters.ValidIssuers)
        {
            if (string.IsNullOrEmpty(validIssuer))
                throw new ArgumentException(
                    "At least one valid issuer must be named, and none may be empty.",
                    nameof(parameters)
                );
        }

        if (
            parameters.ValidationKeys is null
            && parameters.ResolveValidationKeysAsync is null
            && parameters.CertificateChainPolicy is null
        )
            throw new ArgumentException(
                "The validation keys, a callback that resolves them, or a certificate chain policy must be given.",
                nameof(parameters)
            );

        CoseCertificateChainPolicy.ThrowIfUnsafe(
            parameters.CertificateChainPolicy,
            nameof(parameters)
        );

        if (parameters.ClockSkew < TimeSpan.Zero)
            throw new ArgumentException("The clock skew must not be negative.", nameof(parameters));

        if (parameters.MaxLifetime is { } maxLifetime && maxLifetime <= TimeSpan.Zero)
            throw new ArgumentException(
                "The maximum lifetime must be positive.",
                nameof(parameters)
            );

        if (parameters.ValidAudiences is { Count: 0 })
            throw new ArgumentException(
                "When valid audiences are given, at least one must be named.",
                nameof(parameters)
            );

        if (
            parameters.DecryptionKeys is not null
            && parameters.ValidContentEncryptionAlgorithms.Count == 0
        )
            throw new ArgumentException(
                "When decryption keys are given, at least one valid content encryption algorithm must be named.",
                nameof(parameters)
            );

        // See ADR-1666 decision 1: a list policy the validator refuses is refused before the token is read.
        if (parameters.TokenStatusCheck is { } tokenStatusCheck)
        {
            var statusListParameters = tokenStatusCheck.StatusListTokenParameters;
            CheckParameters(statusListParameters);
            // The list's own validation reads its policy again; this read only refuses it before the token is read.
            _ = ReadCountersignaturePolicy(statusListParameters);
        }
    }

    /// <summary>
    /// Copies the countersignature policy of validation parameters and refuses the copy when it states no usable rule,
    /// before the token is read, so a collection the caller changes afterwards changes nothing the validator applies.
    /// </summary>
    /// <param name="parameters">What the validator accepts.</param>
    /// <returns>The checked copy of the policy, or <see langword="null"/> when the parameters name none.</returns>
    /// <exception cref="ArgumentNullException">The policy's valid algorithms, keys or standalone countersignatures are
    /// <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The policy names no valid algorithm, names an abbreviated algorithm that is
    /// not a registered COSE signature algorithm, or has a certificate chain policy that breaks the rule of
    /// <see cref="CoseCertificateChainPolicy.ThrowIfUnsafe"/>.</exception>
    // See ADR-1670 decision 5.
    private CwtCountersignaturePolicy? ReadCountersignaturePolicy(
        CwtValidationParameters parameters
    )
    {
        if (parameters.Countersignatures is not { } given)
            return null;

        var policy = CopyCountersignaturePolicy(given);
        if (policy.ValidAlgorithms.Count == 0)
            throw new ArgumentException(
                "At least one valid countersignature algorithm must be named.",
                nameof(parameters)
            );

        if (
            policy.AbbreviatedAlgorithm is { } identifier
            && (
                !AlgorithmCatalog.TryGet(identifier, out var binding)
                || binding.Algorithm.Kind != CoseAlgorithmKind.Signature
            )
        )
            throw new ArgumentException(
                "The abbreviated countersignature algorithm is not a registered COSE signature algorithm.",
                nameof(parameters)
            );

        CoseCertificateChainPolicy.ThrowIfUnsafe(policy.CertificateChainPolicy, nameof(parameters));
        return policy;
    }

    /// <summary>
    /// Copies a countersignature policy, each of its collections into a new one.
    /// </summary>
    /// <param name="policy">The caller's policy.</param>
    /// <returns>The copy.</returns>
    /// <exception cref="ArgumentNullException">The policy's valid algorithms, keys or standalone countersignatures are
    /// <see langword="null"/>.</exception>
    private static CwtCountersignaturePolicy CopyCountersignaturePolicy(
        CwtCountersignaturePolicy policy
    )
    {
        ArgumentNullException.ThrowIfNull(policy.ValidAlgorithms);
        ArgumentNullException.ThrowIfNull(policy.Keys);
        ArgumentNullException.ThrowIfNull(policy.StandaloneCountersignatures);

        return new CwtCountersignaturePolicy
        {
            ValidAlgorithms = [.. policy.ValidAlgorithms],
            Keys = [.. policy.Keys],
            StandaloneCountersignatures = [.. policy.StandaloneCountersignatures],
            AbbreviatedAlgorithm = policy.AbbreviatedAlgorithm,
            ExternalAad = policy.ExternalAad,
            CertificateChainPolicy = policy.CertificateChainPolicy,
        };
    }

    /// <summary>
    /// Creates the parameters that verify the countersignatures a policy names.
    /// </summary>
    /// <param name="policy">The countersignature policy.</param>
    /// <param name="parameters">What the validator accepts.</param>
    /// <param name="untaggedMessageType">The type to assume when the message carries no tag.</param>
    /// <returns>The parameters.</returns>
    private static CoseCountersignatureParameters CreateCountersignatureParameters(
        CwtCountersignaturePolicy policy,
        CwtValidationParameters parameters,
        CoseMessageType? untaggedMessageType
    ) =>
        new()
        {
            ValidAlgorithms = policy.ValidAlgorithms,
            Keys = policy.Keys,
            AbbreviatedAlgorithm = policy.AbbreviatedAlgorithm,
            ExternalAad = policy.ExternalAad,
            UnderstoodCriticalHeaders = parameters.UnderstoodCriticalHeaders,
            UntaggedMessageType = untaggedMessageType,
            ClockSkew = parameters.ClockSkew,
            CertificateChainPolicy = policy.CertificateChainPolicy,
        };

    /// <summary>
    /// Verifies the countersignatures a message carries, and then those held apart from it.
    /// </summary>
    /// <param name="message">The authenticated message of the token.</param>
    /// <param name="standaloneCountersignatures">The standalone countersignatures of the token.</param>
    /// <param name="parameters">What the validator accepts of the countersignatures.</param>
    /// <returns>The result of each countersignature, those the message carries first.</returns>
    /// <exception cref="CoseException">The message or a standalone countersignature is malformed or exceeds a
    /// limit.</exception>
    private List<CoseCountersignatureResult> VerifyCountersignatures(
        ReadOnlyMemory<byte> message,
        IReadOnlyList<ReadOnlyMemory<byte>> standaloneCountersignatures,
        CoseCountersignatureParameters parameters
    )
    {
        var carried = Serializer.VerifyCountersignatures(message, parameters);
        var results = new List<CoseCountersignatureResult>(
            carried.Count + standaloneCountersignatures.Count
        );
        results.AddRange(carried);
        foreach (var countersignature in standaloneCountersignatures)
        {
            var result = Serializer.VerifyStandaloneCountersignature(
                message,
                countersignature,
                CoseCountersignatureTarget.Message,
                parameters
            );
            results.Add(result);
        }

        return results;
    }

    /// <summary>
    /// Determines whether a countersignature of the message body verified.
    /// </summary>
    /// <param name="results">The results of the countersignatures.</param>
    /// <returns><c>true</c> when a result is verified and counters the message body; otherwise, <c>false</c>.</returns>
    private static bool HasVerifiedBodyCountersignature(
        IReadOnlyList<CoseCountersignatureResult> results
    )
    {
        // Only a countersignature of the body vouches for the claims; see ADR-1670 decision 5.
        foreach (var result in results)
        {
            if (result.IsVerified && result.Target.Equals(CoseCountersignatureTarget.Message))
                return true;
        }

        return false;
    }

    private static async ValueTask<IReadOnlyCollection<SecretKey>> ResolveKeysAsync(
        CwtValidationParameters parameters,
        CoseMessageInfo info,
        CancellationToken cancellationToken
    )
    {
        var resolver = parameters.ResolveValidationKeysAsync
            ?? throw new InvalidOperationException("No validation key source is available.");
        return await resolver(info, cancellationToken).ConfigureAwait(false) ?? [];
    }

    private static CwtValidationResult? CheckAudience(
        CwtClaimsSet claims,
        CwtValidationParameters parameters
    )
    {
        if (parameters.ValidAudiences is not { } validAudiences)
        {
            // The validator identifies with no audience, so a token addressed to one is not meant for it
            // (RFC 8392 §3.1.3, RFC 7519 §4.1.3).
            return claims.Claims.ContainsKey(CwtClaimKeys.Audience)
                ? CwtValidationResult.Fail(
                    CwtValidationFailureCodes.InvalidAudience,
                    "The token names an audience and the validator names none."
                )
                : null;
        }

        foreach (var audience in claims.Audiences)
        {
            if (ContainsOrdinal(validAudiences, audience))
                return null;
        }

        return CwtValidationResult.Fail(
            CwtValidationFailureCodes.InvalidAudience,
            "The audience of the token is not accepted."
        );
    }

    // Ordinal whatever comparer the caller's collection was built with: values.Contains(value) would use a HashSet's
    // own comparer, such as StringComparer.OrdinalIgnoreCase, through ICollection<T>.Contains.
    private static bool ContainsOrdinal(IReadOnlyCollection<string> values, string value)
    {
        foreach (var candidate in values)
        {
            if (string.Equals(candidate, value, StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    private CwtValidationResult? CheckLifetime(
        CwtClaimsSet claims,
        CwtValidationParameters parameters
    )
    {
        var notBefore = claims.NotBefore;
        var issuedAt = claims.IssuedAt;
        var expires = claims.ExpiresAt;

        if (notBefore is null && parameters.RequireNotBefore)
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.InvalidLifetime,
                "The token is missing a not-before time."
            );

        if (issuedAt is null && parameters.RequireIssuedAt)
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.InvalidLifetime,
                "The token is missing an issued-at time."
            );

        // A lifetime cap cannot hold for a token that never expires.
        if (
            expires is null
            && (parameters.RequireExpirationTime || parameters.MaxLifetime.HasValue)
        )
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.InvalidLifetime,
                "The token is missing an expiration time."
            );

        if (notBefore > expires)
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.InvalidLifetime,
                "The not-before time of the token is after its expiration time."
            );

        var nowTicks = TimeProvider.GetTimestampWithPrecisionInSeconds();
        var clockSkewTicks = parameters.ClockSkew.Ticks;
        // Saturated, so a clock skew near TimeSpan.MaxValue cannot overflow.
        var latestStartTicks =
            clockSkewTicks > DateTimeOffset.MaxValue.UtcTicks - nowTicks
                ? DateTimeOffset.MaxValue.UtcTicks
                : nowTicks + clockSkewTicks;

        if (notBefore?.UtcTicks > latestStartTicks)
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.NotYetValid,
                "The token is not valid yet."
            );

        if (issuedAt?.UtcTicks > latestStartTicks)
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.NotYetValid,
                "The token was issued in the future."
            );

        if (expires?.UtcTicks < nowTicks - clockSkewTicks)
            return CwtValidationResult.Fail(
                CwtValidationFailureCodes.Expired,
                "The token has expired."
            );

        if (parameters.MaxLifetime is { } maxLifetime && expires is { } expiresAt)
        {
            // Measured from the earliest asserted start; a token asserting none starts at latestStartTicks.
            var startTicks = Math.Min(
                issuedAt?.UtcTicks ?? latestStartTicks,
                notBefore?.UtcTicks ?? latestStartTicks
            );
            if (expiresAt.UtcTicks - startTicks > maxLifetime.Ticks)
                return CwtValidationResult.Fail(
                    CwtValidationFailureCodes.InvalidLifetime,
                    "The lifetime of the token exceeds the maximum."
                );
        }

        return null;
    }
}
