// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Unicode;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Json;
using NCode.Jose.Time;
using NCode.Jwt.SdJwt.Digests;
using NCode.Jwt.SdJwt.Processing;
using NCode.Jwt.SdJwt.Telemetry;
using NCode.Jwt.SdJwt.Verification;
using NCode.Secrets.Keys;

namespace NCode.Jwt.SdJwt.Presentation;

/// <summary>
/// Provides the default implementation of <see cref="ISdJwtHolder"/>. The presentation is the issuer-signed JWT
/// followed by the chosen disclosures in the order the issuer gave them, and the Key Binding JWT is a compact
/// <c>kb+jwt</c> JWS over <c>iat</c>, <c>aud</c>, <c>nonce</c> and the <c>sd_hash</c> of everything before it, computed
/// with the SD-JWT's own <c>_sd_alg</c> (RFC 9901 §4.3).
/// </summary>
/// <param name="joseSerializer">The JOSE serializer that reads the issuer-signed JWT and signs the Key Binding
/// JWT.</param>
/// <param name="digestAlgorithmCatalog">The registered hash algorithms.</param>
/// <param name="timeProvider">The clock that stamps the Key Binding JWT's <c>iat</c> claim.</param>
/// <param name="optionsAccessor">The accessor of the limits.</param>
/// <param name="algorithmCollectionProvider">
/// The provider of the registered algorithms, which tag each presentation's telemetry.
/// </param>
/// <param name="metrics">The <see cref="SdJwtMetrics"/> that record each presentation's duration and span.</param>
// See ADR-1405.
internal class DefaultSdJwtHolder(
    IJoseSerializer joseSerializer,
    ISdJwtDigestAlgorithmCatalog digestAlgorithmCatalog,
    TimeProvider timeProvider,
    IOptions<SdJwtOptions> optionsAccessor,
    IAlgorithmCollectionProvider algorithmCollectionProvider,
    SdJwtMetrics metrics
) : ISdJwtHolder
{
    private const int JwsPayloadSegment = 1;

    private IJoseSerializer JoseSerializer { get; } = joseSerializer;
    private ISdJwtDigestAlgorithmCatalog DigestAlgorithmCatalog { get; } = digestAlgorithmCatalog;
    private TimeProvider TimeProvider { get; } = timeProvider;
    private SdJwtOptions Options { get; } = optionsAccessor.Value;

    /// <summary>
    /// Gets the provider of the registered algorithms.
    /// </summary>
    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; } =
        algorithmCollectionProvider;

    /// <summary>
    /// Gets the metrics that record each presentation's duration and span.
    /// </summary>
    private SdJwtMetrics Metrics { get; } = metrics;

    /// <inheritdoc />
    public SelectiveDisclosureJwt Parse(string serialized) =>
        SdJwtSerialization.Parse(serialized, Options.MaxDisclosureCount);

    /// <inheritdoc />
    public IReadOnlyList<DisclosedClaim> ResolveDisclosures(SelectiveDisclosureJwt sdJwt)
    {
        ArgumentNullException.ThrowIfNull(sdJwt);

        return Resolve(sdJwt).Processed.Disclosed;
    }

    /// <inheritdoc />
    public ValueTask<string> CreatePresentationAsync(
        SdJwtPresentationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        // One check, and no extra state machine when nothing listens (ADR-1639).
        if (!Metrics.Present.IsEnabled)
            return PresentSdJwtAsync(parameters, cancellationToken);

        return PresentMeasuredAsync(parameters, cancellationToken);
    }

    /// <summary>
    /// Creates a presentation and records the presentation's duration and span. The span starts inside this
    /// asynchronous method, so the caller's current activity is the same before and after the call.
    /// </summary>
    /// <param name="parameters">The parameters of the presentation.</param>
    /// <param name="cancellationToken">The token to cancel the presentation.</param>
    /// <returns>The presentation.</returns>
    private async ValueTask<string> PresentMeasuredAsync(
        SdJwtPresentationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var algorithm = GetAlgorithmTag(parameters);
        var measurement = Metrics.Present.Start(algorithm);
        string presentation;
        try
        {
            presentation = await PresentSdJwtAsync(parameters, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = SdJwtMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return presentation;
    }

    /// <summary>
    /// Gets the attribute value for the algorithm of a presentation's issuer-signed JWT: the <c>alg</c> of its header.
    /// </summary>
    /// <param name="parameters">The parameters of the presentation, or <see langword="null"/>, which the presentation
    /// itself reports.</param>
    /// <returns>The registered algorithm's name, or <see cref="SdJwtMetrics.Other"/>.</returns>
    private string GetAlgorithmTag(SdJwtPresentationParameters? parameters)
    {
        var issuerSignedJwt = parameters?.SdJwt?.IssuerSignedJwt;
        var algorithms = AlgorithmCollectionProvider.Collection;
        return SdJwtMetrics.GetHeaderAlgorithmTag(JoseSerializer, algorithms, issuerSignedJwt);
    }

    /// <summary>
    /// Creates a presentation: the issuer-signed JWT, the chosen disclosures and those that carry their digests, and a
    /// Key Binding JWT when the parameters ask for one.
    /// </summary>
    /// <param name="parameters">The parameters of the presentation.</param>
    /// <param name="cancellationToken">The token to cancel the presentation.</param>
    /// <returns>The presentation.</returns>
    private async ValueTask<string> PresentSdJwtAsync(
        SdJwtPresentationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(parameters);

        var sdJwt = parameters.SdJwt;
        var keyBinding = parameters.KeyBinding;
        if (keyBinding is not null)
        {
            if (keyBinding.SigningCredentials.SecretKey is not AsymmetricSecretKey)
                throw new ArgumentException(
                    "The Key Binding JWT must be signed with an asymmetric key.",
                    nameof(parameters)
                );

            if (string.IsNullOrEmpty(keyBinding.Audience))
                throw new ArgumentException(
                    "The Key Binding JWT's audience must not be empty.",
                    nameof(parameters)
                );

            if (string.IsNullOrEmpty(keyBinding.Nonce))
                throw new ArgumentException(
                    "The Key Binding JWT's nonce must not be empty.",
                    nameof(parameters)
                );
        }

        var (algorithm, processed) = Resolve(sdJwt);
        var parentsByDisclosure = new Dictionary<Disclosure, Disclosure?>(
            ReferenceEqualityComparer.Instance
        );
        foreach (var disclosed in processed.Disclosed)
            parentsByDisclosure[disclosed.Disclosure] = disclosed.Parent;

        var selected = new HashSet<Disclosure>(ReferenceEqualityComparer.Instance);
        foreach (var disclosure in parameters.Disclosures)
        {
            if (!parentsByDisclosure.ContainsKey(disclosure))
                throw new ArgumentException(
                    "A disclosure to reveal is not a disclosure of the SD-JWT.",
                    nameof(parameters)
                );

            // A nested disclosure is resolved only through the disclosure that carries its digest.
            for (var current = disclosure; current is not null && selected.Add(current); )
                current = parentsByDisclosure[current];
        }

        var presented = new List<Disclosure>(selected.Count);
        foreach (var disclosure in sdJwt.Disclosures)
        {
            if (selected.Contains(disclosure))
                presented.Add(disclosure);
        }

        var presentation = SdJwtSerialization.Serialize(
            sdJwt.IssuerSignedJwt,
            presented,
            keyBindingJwt: null
        );

        if (keyBinding is null)
            return presentation;

        return presentation
            + await CreateKeyBindingJwtAsync(keyBinding, algorithm, presentation, cancellationToken)
                .ConfigureAwait(false);
    }

    private async ValueTask<string> CreateKeyBindingJwtAsync(
        SdJwtKeyBindingParameters keyBinding,
        SdJwtDigestAlgorithm algorithm,
        string presentation,
        CancellationToken cancellationToken
    )
    {
        var payload = new Dictionary<string, object>
        {
            [JoseClaimNames.Payload.Iat] = TimeProvider
                .GetUtcNowWithPrecisionInSeconds()
                .ToUnixTimeSeconds(),
            [JoseClaimNames.Payload.Aud] = keyBinding.Audience,
            [JoseClaimNames.Payload.Nonce] = keyBinding.Nonce,
            [JoseClaimNames.Payload.SdHash] = algorithm.ComputeDigest(presentation),
        };

        var signature = new JoseSignatureParameters(keyBinding.SigningCredentials)
        {
            TokenType = JoseTokenTypes.KeyBindingJwt,
        };
        var signingParameters = new JoseSigningParameters(signature);
        var encoder = JoseSerializer.CreateEncoder(signingParameters);
        return await encoder.EncodeAsync(payload, cancellationToken).ConfigureAwait(false);
    }

    private (SdJwtDigestAlgorithm Algorithm, ProcessedSdJwtPayload Processed) Resolve(
        SelectiveDisclosureJwt sdJwt
    )
    {
        var payload = ReadPayload(sdJwt.IssuerSignedJwt);
        var algorithm = DigestAlgorithmCatalog.Resolve(payload);
        var processor = new SdJwtPayloadProcessor(
            algorithm,
            Options.MaxNestingDepth,
            profile: null
        );
        return (algorithm, processor.Process(payload, sdJwt.Disclosures));
    }

    // The holder reads the payload it was issued without verifying the signature; verification is the verifier's.
    private JsonElement ReadPayload(string issuerSignedJwt)
    {
        CompactJoseToken compactJwt;
        try
        {
            compactJwt =
                JoseSerializer.Parse(issuerSignedJwt) as CompactJoseToken
                ?? throw new SdJwtException(
                    SdJwtVerificationFailureCodes.InvalidSdJwt,
                    "The issuer-signed JWT must be a compact JWS."
                );
        }
        catch (JoseException exception)
        {
            throw new SdJwtException(
                SdJwtVerificationFailureCodes.InvalidSdJwt,
                "The issuer-signed JWT is not a JOSE token in compact form.",
                exception
            );
        }

        if (
            compactJwt.ProtectionType != JoseProtectionTypes.Jws
            || compactJwt.Header.TryGetPropertyValue<bool>(JoseClaimNames.Header.B64, out var b64)
                && !b64
        )
            throw new SdJwtException(
                SdJwtVerificationFailureCodes.InvalidSdJwt,
                "The issuer-signed JWT must be a compact JWS with a base64url-encoded payload."
            );

        var encodedPayload = compactJwt.Segments[JwsPayloadSegment].Span;
        try
        {
            using var lease = BinaryTextEncoding.RentDecoded(
                encodedPayload,
                BinaryTextFormat.Base64UrlStrict,
                isSensitive: false,
                out Span<byte> utf8Json
            );

            // System.Text.Json checks a string's UTF-8 and its escapes only when the string is read, so a payload
            // that is not valid UTF-8, or that escapes an unpaired surrogate, is refused before it is parsed.
            if (!Utf8.IsValid(utf8Json) || JsonElements.HasUnpairedSurrogateEscape(utf8Json))
                throw new SdJwtException(
                    SdJwtVerificationFailureCodes.InvalidSdJwt,
                    "The issuer-signed JWT payload must be a base64url-encoded JSON object."
                );

            var payload = JsonElement.Parse(utf8Json);
            if (payload.ValueKind != JsonValueKind.Object)
                throw new SdJwtException(
                    SdJwtVerificationFailureCodes.InvalidSdJwt,
                    "The issuer-signed JWT payload must be a JSON object."
                );

            return payload;
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            throw new SdJwtException(
                SdJwtVerificationFailureCodes.InvalidSdJwt,
                "The issuer-signed JWT payload must be a base64url-encoded JSON object.",
                exception
            );
        }
    }
}
