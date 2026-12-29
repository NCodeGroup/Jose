// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Json;
using NCode.Jose.StatusLists;
using NCode.Jwt.SdJwt.Digests;
using NCode.Jwt.SdJwt.Processing;
using NCode.Jwt.SdJwt.Profiles;
using NCode.Jwt.SdJwt.Telemetry;
using NCode.Jwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Jwt.SdJwt.Verification;

/// <summary>
/// Provides the default implementation of <see cref="ISdJwtVerifier"/>. The issuer-signed JWT and the Key Binding JWT
/// are validated by the JWT validator, so their signature, algorithm and key policy is the family's one policy; the
/// issuer-signed JWT must be a compact JWS, so a Nested JWT is refused whatever decryption keys the caller's parameters
/// name; the disclosures are resolved under the rules of RFC 9901 §7.1; and the Key Binding JWT's <c>nonce</c>,
/// <c>sd_hash</c> and <c>iat</c> are checked here, against the presentation as received. A failure reason never carries
/// the token: a JWT the validator could not decode is reported by its failure code and fixed text. The confirmation-key
/// resolvers are validated as a whole when the verifier is composed: each <c>cnf</c> member has exactly one resolver.
/// </summary>
// See ADR-1405.
internal class DefaultSdJwtVerifier : ISdJwtVerifier
{
    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultSdJwtVerifier"/> class.
    /// </summary>
    /// <param name="jwtValidator">The JWT validator that verifies the issuer-signed JWT and the Key Binding
    /// JWT.</param>
    /// <param name="digestAlgorithmCatalog">The registered hash algorithms.</param>
    /// <param name="confirmationKeyResolvers">The registered resolvers of the holder key from the <c>cnf</c> claim,
    /// consulted in registration order.</param>
    /// <param name="timeProvider">The clock the Key Binding JWT's freshness is judged by.</param>
    /// <param name="optionsAccessor">The accessor of the limits.</param>
    /// <param name="joseSerializer">The JOSE serializer that reads the presentation's issuer-signed JWT header for its
    /// telemetry.</param>
    /// <param name="algorithmCollectionProvider">
    /// The provider of the registered algorithms, which tag each verification's telemetry.
    /// </param>
    /// <param name="metrics">The <see cref="SdJwtMetrics"/> that record each verification's duration and span.</param>
    /// <exception cref="InvalidOperationException">A resolver is <c>null</c>, names an empty or whitespace member, or
    /// names the member of another resolver.</exception>
    public DefaultSdJwtVerifier(
        IJwtValidator jwtValidator,
        ISdJwtDigestAlgorithmCatalog digestAlgorithmCatalog,
        IEnumerable<IConfirmationKeyResolver> confirmationKeyResolvers,
        TimeProvider timeProvider,
        IOptions<SdJwtOptions> optionsAccessor,
        IJoseSerializer joseSerializer,
        IAlgorithmCollectionProvider algorithmCollectionProvider,
        SdJwtMetrics metrics
    )
    {
        ArgumentNullException.ThrowIfNull(confirmationKeyResolvers);

        JwtValidator = jwtValidator;
        DigestAlgorithmCatalog = digestAlgorithmCatalog;
        ConfirmationKeyResolvers = ValidateResolvers(confirmationKeyResolvers);
        TimeProvider = timeProvider;
        Options = optionsAccessor.Value;
        JoseSerializer = joseSerializer;
        AlgorithmCollectionProvider = algorithmCollectionProvider;
        Metrics = metrics;
    }

    private IJwtValidator JwtValidator { get; }
    private ISdJwtDigestAlgorithmCatalog DigestAlgorithmCatalog { get; }
    private IConfirmationKeyResolver[] ConfirmationKeyResolvers { get; }
    private TimeProvider TimeProvider { get; }
    private SdJwtOptions Options { get; }

    /// <summary>
    /// Gets the JOSE serializer that reads the presentation's issuer-signed JWT header for its telemetry.
    /// </summary>
    private IJoseSerializer JoseSerializer { get; }

    /// <summary>
    /// Gets the provider of the registered algorithms.
    /// </summary>
    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; }

    /// <summary>
    /// Gets the metrics that record each verification's duration and span.
    /// </summary>
    private SdJwtMetrics Metrics { get; }

    private static IConfirmationKeyResolver[] ValidateResolvers(
        IEnumerable<IConfirmationKeyResolver> confirmationKeyResolvers
    )
    {
        var resolvers = new List<IConfirmationKeyResolver>();
        var members = new HashSet<string>(StringComparer.Ordinal);
        foreach (var resolver in confirmationKeyResolvers)
        {
            if (resolver is null)
                throw new InvalidOperationException(
                    "A registered SD-JWT confirmation-key resolver is null."
                );

            if (string.IsNullOrWhiteSpace(resolver.Member))
                throw new InvalidOperationException(
                    "A registered SD-JWT confirmation-key resolver names an empty 'cnf' member."
                );

            if (!members.Add(resolver.Member))
                throw new InvalidOperationException(
                    $"The 'cnf' member '{resolver.Member}' has more than one registered SD-JWT confirmation-key resolver."
                );

            resolvers.Add(resolver);
        }

        return [.. resolvers];
    }

    /// <inheritdoc />
    public ValueTask<SdJwtVerificationResult> VerifyAsync(
        string presentation,
        SdJwtVerificationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        // One check, and no extra state machine when nothing listens (ADR-1639).
        if (!Metrics.Verify.IsEnabled)
            return VerifyPresentationAsync(presentation, parameters, cancellationToken);

        return VerifyMeasuredAsync(presentation, parameters, cancellationToken);
    }

    /// <summary>
    /// Verifies a presentation and records the verification's duration and span. The span starts inside this
    /// asynchronous method, so the caller's current activity is the same before and after the call.
    /// </summary>
    /// <param name="presentation">The presentation to verify.</param>
    /// <param name="parameters">The parameters of the verification.</param>
    /// <param name="cancellationToken">The token to cancel the verification.</param>
    /// <returns>The verification's result.</returns>
    private async ValueTask<SdJwtVerificationResult> VerifyMeasuredAsync(
        string presentation,
        SdJwtVerificationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var algorithms = AlgorithmCollectionProvider.Collection;
        var algorithm = SdJwtMetrics.GetPresentationAlgorithmTag(
            JoseSerializer,
            algorithms,
            presentation
        );
        var measurement = Metrics.Verify.Start(algorithm);
        SdJwtVerificationResult result;
        try
        {
            result = await VerifyPresentationAsync(presentation, parameters, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = SdJwtMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        if (result.FailureCode is { } resultCode)
            measurement.RecordFailure(resultCode);
        else
            measurement.RecordSuccess();

        return result;
    }

    /// <summary>
    /// Verifies a presentation: checks the parameters, then validates the issuer-signed JWT, resolves the disclosures
    /// and checks the Key Binding JWT, and reports a rejected presentation by its failure code in the result.
    /// </summary>
    /// <param name="presentation">The presentation to verify.</param>
    /// <param name="parameters">The parameters of the verification.</param>
    /// <param name="cancellationToken">The token to cancel the verification.</param>
    /// <returns>The verification's result.</returns>
    private async ValueTask<SdJwtVerificationResult> VerifyPresentationAsync(
        string presentation,
        SdJwtVerificationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(parameters);

        // The signature algorithms of the issuer-signed JWT are a trust boundary: an unset list permits nothing.
        if (parameters.IssuerJwtParameters.ValidSignatureAlgorithms is null)
            throw new ArgumentException(
                "The issuer JWT parameters must name the signature algorithms the issuer-signed JWT may use.",
                nameof(parameters)
            );

        if (parameters.KeyBinding is { } requirement)
            ValidateRequirement(requirement, nameof(parameters));

        try
        {
            return await VerifyCoreAsync(presentation, parameters, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (SdJwtException exception)
        {
            return SdJwtVerificationResult.Fail(exception.FailureCode, exception.Message);
        }
    }

    // A requirement built from a missing value would let any captured Key Binding JWT replay, so each value fails
    // closed before the presentation is read.
    private static void ValidateRequirement(
        SdJwtKeyBindingRequirement requirement,
        string paramName
    )
    {
        if (string.IsNullOrEmpty(requirement.Audience))
            throw new ArgumentException(
                "The key binding requirement's audience must not be empty.",
                paramName
            );

        if (string.IsNullOrEmpty(requirement.Nonce))
            throw new ArgumentException(
                "The key binding requirement's nonce must not be empty.",
                paramName
            );

        if (requirement.MaxAge <= TimeSpan.Zero)
            throw new ArgumentException(
                "The key binding requirement's maximum age must be positive.",
                paramName
            );

        if (requirement.ClockSkew < TimeSpan.Zero)
            throw new ArgumentException(
                "The key binding requirement's clock skew must not be negative.",
                paramName
            );
    }

    private async ValueTask<SdJwtVerificationResult> VerifyCoreAsync(
        string presentation,
        SdJwtVerificationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var sdJwt = SdJwtSerialization.Parse(presentation, Options.MaxDisclosureCount);

        var issuerResult = await JwtValidator
            .ValidateAsync(sdJwt.IssuerSignedJwt, parameters.IssuerJwtParameters, cancellationToken)
            .ConfigureAwait(false);
        if (!issuerResult.IsValid)
        {
            var issuerFailure = DescribeFailure(
                "The issuer-signed JWT",
                issuerResult.FailureCode,
                issuerResult.Exception
            );
            return SdJwtVerificationResult.Fail(issuerResult.FailureCode, issuerFailure);
        }

        var issuerJwt = issuerResult.DecodedJwt;
        if (issuerJwt.EncryptionHeader is not null)
            return SdJwtVerificationResult.Fail(
                SdJwtVerificationFailureCodes.InvalidSdJwt,
                "The issuer-signed JWT must be a compact JWS."
            );

        if (issuerJwt.SigningKey is not AsymmetricSecretKey)
            return SdJwtVerificationResult.Fail(
                JwtValidationFailureCodes.AlgorithmNotPermitted,
                "The issuer-signed JWT must be signed with an asymmetric key."
            );

        var payload = issuerJwt.Payload;
        if (payload.ValueKind != JsonValueKind.Object)
            return SdJwtVerificationResult.Fail(
                SdJwtVerificationFailureCodes.InvalidSdJwt,
                "The issuer-signed JWT payload must be a JSON object."
            );

        // Only an x5c key resolution records the certificate, and the JWT validator has bound the 'iss' claim to it
        // through the requirement UseX509CertificateChain adds; a key from another mechanism binds no certificate.
        // See ADR-1652 decisions 4 and 5 and ADR-1664 decision 4.
        string? issuerCertificateSubject = null;
        if (
            issuerResult.PropertyBag.TryGetValue(
                X509ChainIssuer.PropertyKey,
                out var certificateIssuer
            ) && certificateIssuer is not null
        )
            issuerCertificateSubject = certificateIssuer.Subject;

        var profile = parameters.Profile;
        if (profile is not null)
        {
            if (
                !issuerJwt.Header.TryGetPropertyValue<string>(
                    JoseClaimNames.Header.Typ,
                    out var typ
                ) || !JoseTokenTypes.AreSame(typ, profile.TokenType)
            )
                return SdJwtVerificationResult.Fail(
                    JwtValidationFailureCodes.InvalidTokenType,
                    $"The issuer-signed JWT 'typ' header must be '{profile.TokenType}' under the '{profile.Name}' profile."
                );

            foreach (var requiredClaim in profile.RequiredClaims)
            {
                if (
                    !payload.TryGetPropertyValue<string>(requiredClaim, out var value)
                    || string.IsNullOrEmpty(value)
                )
                    return SdJwtVerificationResult.Fail(
                        SdJwtVerificationFailureCodes.MissingRequiredClaim,
                        $"The '{profile.Name}' profile requires the '{requiredClaim}' claim as a non-empty string."
                    );
            }
        }

        // The types and the integrity of the type are read from the issuer-signed payload, where an SD-JWT VC profile
        // keeps them, before any disclosure is resolved. See ADR-1653 decisions 2 to 4.
        string? credentialType = null;
        ImmutableArray<string> credentialTypeAliases = [];
        if (SdJwtVcClaims.IsCredentialProfile(profile))
        {
            var typeFailure = CheckCredentialType(
                payload,
                parameters,
                out var type,
                out credentialTypeAliases
            );
            if (typeFailure is not null)
                return typeFailure;

            credentialType = type;
        }

        var algorithm = DigestAlgorithmCatalog.Resolve(payload);
        var processor = new SdJwtPayloadProcessor(algorithm, Options.MaxNestingDepth, profile);
        var processed = processor.Process(payload, sdJwt.Disclosures);

        SdJwtKeyBinding? keyBinding = null;
        if (parameters.KeyBinding is { } requirement)
        {
            var keyBindingResult = await VerifyKeyBindingAsync(
                    presentation,
                    sdJwt,
                    payload,
                    algorithm,
                    requirement,
                    cancellationToken
                )
                .ConfigureAwait(false);
            if (!keyBindingResult.IsValid)
                return keyBindingResult.Failure;

            keyBinding = keyBindingResult.KeyBinding;
        }

        // The status is checked after every other rule, so a refused presentation fetches no list (ADR-1732), and a
        // status the check accepted unread is reported on the result (ADR-1738).
        var isStatusUnavailable = false;
        if (parameters.StatusCheck is { } statusCheck)
        {
            var statusOutcome = await CheckStatusAsync(payload, statusCheck, cancellationToken)
                .ConfigureAwait(false);
            if (!statusOutcome.IsValid)
                return statusOutcome.Failure;

            isStatusUnavailable = statusOutcome.IsStatusUnavailable;
        }

        var claims = JsonSerializer.SerializeToElement(
            processed.Claims,
            SdJwtJsonSerializerContext.Default.JsonObject
        );
        return SdJwtVerificationResult.Success(
            sdJwt,
            issuerJwt,
            claims,
            processed.Disclosed,
            keyBinding,
            credentialType,
            credentialTypeAliases,
            issuerCertificateSubject,
            isStatusUnavailable
        );
    }

    /// <summary>
    /// Checks the status of a credential whose other rules have passed: reads the <c>status.status_list</c> reference of
    /// its issuer-signed payload, asks the resolver of <paramref name="check"/> for the status at its index and accepts
    /// the credential only when that status is one the check accepts, or when the resolver could not get it and the
    /// check accepts an unavailable status.
    /// </summary>
    /// <param name="payload">The issuer-signed payload.</param>
    /// <param name="check">The check to apply.</param>
    /// <param name="cancellationToken">A token that cancels the check.</param>
    /// <returns>The outcome: the failed result, or the accepted status, read or unavailable.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> is canceled.</exception>
    // See ADR-1732 decisions 1, 2 and 4, and ADR-1738.
    private static async ValueTask<StatusCheckOutcome> CheckStatusAsync(
        JsonElement payload,
        SdJwtStatusCheck check,
        CancellationToken cancellationToken
    )
    {
        if (!TryReadStatusReference(payload, out var reference))
        {
            return StatusCheckOutcome.Fail(
                JwtValidationFailureCodes.InvalidStatusReference,
                "The issuer-signed JWT has no valid 'status.status_list' reference with an 'idx' and a 'uri'."
            );
        }

        byte status;
        try
        {
            status = await check
                .Resolver.ResolveStatusAsync(reference, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (StatusListException exception)
        {
            var failureCode = string.Equals(
                exception.FailureCode,
                StatusListFailureCodes.StatusIndexOutOfRange,
                StringComparison.Ordinal
            )
                ? JwtValidationFailureCodes.StatusIndexOutOfRange
                : JwtValidationFailureCodes.StatusListRejected;
            return StatusCheckOutcome.Fail(
                failureCode,
                $"The status list was refused ({exception.FailureCode}), so the credential's status was not accepted."
            );
        }
        catch (Exception exception)
            when (exception is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            if (check.AcceptUnavailableStatus)
                return StatusCheckOutcome.Unavailable;

            return StatusCheckOutcome.Fail(
                JwtValidationFailureCodes.StatusListUnavailable,
                "The resolver could not get the status list, so the credential's status was not checked."
            );
        }

        if (check.AcceptedStatuses.Contains(status))
            return StatusCheckOutcome.Accepted;

        var statusFailureCode = status switch
        {
            TokenStatuses.Invalid => JwtValidationFailureCodes.TokenRevoked,
            TokenStatuses.Suspended => JwtValidationFailureCodes.TokenSuspended,
            _ => JwtValidationFailureCodes.TokenStatusRefused,
        };
        return StatusCheckOutcome.Fail(
            statusFailureCode,
            $"The status of the credential is 0x{status:X2}."
        );
    }

    /// <summary>
    /// Reads the <c>status.status_list</c> reference of an issuer-signed payload (draft-ietf-oauth-status-list-21 §6.2).
    /// </summary>
    /// <param name="payload">The issuer-signed payload.</param>
    /// <param name="reference">The reference, when the method returns <see langword="true"/>.</param>
    /// <returns>Whether the payload holds a reference with a non-negative whole-number <c>idx</c> and a non-empty
    /// string <c>uri</c>.</returns>
    private static bool TryReadStatusReference(
        JsonElement payload,
        [NotNullWhen(true)] out StatusListReference? reference
    )
    {
        reference = null;

        if (
            !payload.TryGetProperty(JoseClaimNames.Payload.Status, out var status)
            || status.ValueKind != JsonValueKind.Object
            || !status.TryGetProperty(StatusListMemberNames.StatusList, out var list)
            || list.ValueKind != JsonValueKind.Object
        )
            return false;

        if (!list.TryGetPropertyWholeInt64(StatusListMemberNames.Idx, out var index) || index < 0)
            return false;

        if (
            !list.TryGetProperty(StatusListMemberNames.Uri, out var uriElement)
            || uriElement.ValueKind != JsonValueKind.String
            || uriElement.GetString() is not { Length: > 0 } uriValue
        )
            return false;

        reference = new StatusListReference(index, uriValue);
        return true;
    }

    /// <summary>
    /// Checks the claims that type an SD-JWT VC: its <c>aka_vcts</c> and, against the Type Metadata document the caller
    /// supplied, its <c>vct#integrity</c>.
    /// </summary>
    /// <param name="payload">The issuer-signed payload, whose <c>vct</c> the profile has required.</param>
    /// <param name="parameters">What the verifier accepts, which may carry the Type Metadata document.</param>
    /// <param name="credentialType">The credential's <c>vct</c>.</param>
    /// <param name="credentialTypeAliases">The credential's <c>aka_vcts</c>; empty when it has none or the claim is
    /// refused.</param>
    /// <returns>The failed result, or <c>null</c> when the claims pass.</returns>
    private static SdJwtVerificationResult? CheckCredentialType(
        JsonElement payload,
        SdJwtVerificationParameters parameters,
        out string credentialType,
        out ImmutableArray<string> credentialTypeAliases
    )
    {
        credentialType = payload.GetProperty(JoseClaimNames.Payload.Vct).GetString()
            ?? string.Empty;
        if (!SdJwtVcClaims.TryReadAliases(payload, credentialType, out credentialTypeAliases))
            return SdJwtVerificationResult.Fail(
                SdJwtVerificationFailureCodes.InvalidCredentialType,
                SdJwtVcClaims.InvalidAliasesMessage
            );

        if (!SdJwtVcClaims.TryReadIntegrity(payload, out var integrity))
            return SdJwtVerificationResult.Fail(
                SdJwtVerificationFailureCodes.InvalidVctIntegrity,
                SdJwtVcClaims.InvalidIntegrityMessage
            );

        if (
            integrity is not null
            && parameters.TypeMetadataDocument is { } document
            && !VctIntegrity.Matches(integrity, document.Span)
        )
            return SdJwtVerificationResult.Fail(
                SdJwtVerificationFailureCodes.VctIntegrityMismatch,
                "The Type Metadata document doesn't match the 'vct#integrity' claim."
            );

        return null;
    }

    // The JWT validator catches every exception that reading the token throws, cancellation included, and a decode
    // failure's message lists every key tried and its exception types, so cancellation is rethrown and a decode
    // failure is reported by its code and fixed text.
    private static string DescribeFailure(string tokenName, string failureCode, Exception exception)
    {
        if (exception is OperationCanceledException)
            ExceptionDispatchInfo.Capture(exception).Throw();

        var detail = exception is JwtDecodeException or JwtSecretKeyNotFoundException
            ? "The token could not be decoded with the keys the parameters name."
            : exception.Message;
        return $"{tokenName} is invalid ({failureCode}): {detail}";
    }

    private async ValueTask<KeyBindingOutcome> VerifyKeyBindingAsync(
        string presentation,
        SelectiveDisclosureJwt sdJwt,
        JsonElement payload,
        SdJwtDigestAlgorithm algorithm,
        SdJwtKeyBindingRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        if (!sdJwt.HasKeyBinding)
            return KeyBindingOutcome.Fail(
                SdJwtVerificationFailureCodes.KeyBindingRequired,
                "The presentation carries no Key Binding JWT."
            );

        // The holder key is read from the issuer-signed payload before any disclosure is resolved into it, so a
        // disclosure can never supply it (RFC 9901 §4.3).
        var holderKey = await ResolveHolderKeyAsync(payload, cancellationToken)
            .ConfigureAwait(false);
        if (holderKey is null)
            return KeyBindingOutcome.Fail(
                SdJwtVerificationFailureCodes.HolderKeyNotFound,
                "The issuer-signed JWT carries no 'cnf' claim that names a usable holder key."
            );

        var keyBindingParameters = new JwtValidationParameters
        {
            ValidationKeys = [holderKey],
            ValidSignatureAlgorithms = requirement.ValidSignatureAlgorithms,
            ClockSkew = requirement.ClockSkew,
        }
            .ValidateTokenType(JoseTokenTypes.KeyBindingJwt)
            .ValidateAudience(requirement.Audience);

        var result = await JwtValidator
            .ValidateAsync(sdJwt.KeyBindingJwt, keyBindingParameters, cancellationToken)
            .ConfigureAwait(false);
        if (!result.IsValid)
        {
            var keyBindingFailure = DescribeFailure(
                "The Key Binding JWT",
                result.FailureCode,
                result.Exception
            );
            return KeyBindingOutcome.Fail(
                SdJwtVerificationFailureCodes.InvalidKeyBinding,
                keyBindingFailure
            );
        }

        var keyBindingJwt = result.DecodedJwt;
        var claims = keyBindingJwt.Payload;
        if (claims.ValueKind != JsonValueKind.Object)
            return KeyBindingOutcome.Fail(
                SdJwtVerificationFailureCodes.InvalidKeyBinding,
                "The Key Binding JWT payload must be a JSON object."
            );

        if (
            !claims.TryGetPropertyValue<string>(JoseClaimNames.Payload.Nonce, out var nonce)
            || !AreEqual(nonce, requirement.Nonce)
        )
            return KeyBindingOutcome.Fail(
                SdJwtVerificationFailureCodes.InvalidNonce,
                "The Key Binding JWT 'nonce' claim is not the expected nonce."
            );

        // sd_hash covers the presentation exactly as received, up to and including the last '~' (RFC 9901 §4.3.1).
        var keyBindingInput = SdJwtSerialization.GetKeyBindingInput(presentation);
        var expectedSdHash = algorithm.ComputeDigest(keyBindingInput);
        if (
            !claims.TryGetPropertyValue<string>(JoseClaimNames.Payload.SdHash, out var sdHash)
            || !AreEqual(sdHash, expectedSdHash)
        )
            return KeyBindingOutcome.Fail(
                SdJwtVerificationFailureCodes.InvalidSdHash,
                "The Key Binding JWT 'sd_hash' claim is not the digest of the presentation."
            );

        if (!claims.TryGetPropertyNumericDate(JoseClaimNames.Payload.Iat, out var issuedAt))
            return KeyBindingOutcome.Fail(
                SdJwtVerificationFailureCodes.KeyBindingNotFresh,
                "The Key Binding JWT is missing a valid 'iat' claim."
            );

        // Elapsed time is compared, and the skew subtracted from it only once it exceeds the skew, so neither a maximum
        // age nor a clock skew at the end of the TimeSpan range can overflow.
        var now = TimeProvider.GetUtcNow();
        var age = now - issuedAt;
        if (
            issuedAt - now > requirement.ClockSkew
            || (age > requirement.ClockSkew && age - requirement.ClockSkew > requirement.MaxAge)
        )
            return KeyBindingOutcome.Fail(
                SdJwtVerificationFailureCodes.KeyBindingNotFresh,
                "The Key Binding JWT 'iat' claim is in the future or older than the maximum age."
            );

        var keyBinding = new SdJwtKeyBinding
        {
            Jwt = keyBindingJwt,
            HolderKey = holderKey,
            Nonce = nonce,
            IssuedAt = issuedAt,
        };
        return KeyBindingOutcome.Succeed(keyBinding);
    }

    // A nonce and a digest are guard values, compared in fixed time.
    private static bool AreEqual(string presented, string expected)
    {
        var presentedSpan = presented.AsSpan();
        var expectedSpan = expected.AsSpan();
        return CryptographicOperations.FixedTimeEquals(presentedSpan, expectedSpan);
    }

    private async ValueTask<SecretKey?> ResolveHolderKeyAsync(
        JsonElement payload,
        CancellationToken cancellationToken
    )
    {
        if (
            !payload.TryGetPropertyValue<JsonElement>(
                JoseClaimNames.Payload.Cnf,
                out var confirmation
            )
            || confirmation.ValueKind != JsonValueKind.Object
        )
            return null;

        var count = ConfirmationKeyResolvers.Length;
        for (var i = 0; i < count; i++)
        {
            var resolver = ConfirmationKeyResolvers[i];
            if (!confirmation.TryGetProperty(resolver.Member, out _))
                continue;

            var holderKey = await resolver
                .ResolveAsync(confirmation, cancellationToken)
                .ConfigureAwait(false);
            if (holderKey is not null)
                return holderKey;
        }

        return null;
    }
}
