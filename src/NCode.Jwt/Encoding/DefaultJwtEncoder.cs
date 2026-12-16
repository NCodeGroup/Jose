// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Json;
using NCode.Jose.Time;
using NCode.Jwt.Claims;
using NCode.Jwt.Telemetry;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Encoding;

/// <summary>
/// Provides a default implementation for the <see cref="IJwtEncoder"/> interface.
/// </summary>
/// <param name="optionsAccessor">An accessor that provides <see cref="JwtEncoderOptions"/>.</param>
/// <param name="timeProvider">A <see cref="TimeProvider"/> that can be used to get the current time.</param>
/// <param name="joseSerializer">An <see cref="IJoseSerializer"/> instance that provides the core <c>JOSE</c>
/// implementation.</param>
/// <param name="algorithmCollectionProvider">An <see cref="IAlgorithmCollectionProvider"/> that provides the registered
/// algorithms, which tag each encoding's telemetry.</param>
/// <param name="metrics">The <see cref="JwtMetrics"/> that record each encoding's duration and span.</param>
internal sealed class DefaultJwtEncoder(
    IOptions<JwtEncoderOptions> optionsAccessor,
    TimeProvider timeProvider,
    IJoseSerializer joseSerializer,
    IAlgorithmCollectionProvider algorithmCollectionProvider,
    JwtMetrics metrics
) : IJwtEncoder
{
    private JwtEncoderOptions Options { get; } = optionsAccessor.Value;
    private TimeProvider TimeProvider { get; } = timeProvider;
    private IJoseSerializer JoseSerializer { get; } = joseSerializer;

    /// <summary>
    /// Gets the provider of the registered algorithms.
    /// </summary>
    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; } =
        algorithmCollectionProvider;

    /// <summary>
    /// Gets the metrics that record each encoding's duration and span.
    /// </summary>
    private JwtMetrics Metrics { get; } = metrics;

    /// <inheritdoc />
    public ValueTask<string> EncodeAsync(
        JwtEncodingParameters parameters,
        CancellationToken cancellationToken
    )
    {
        // One check, and no extra state machine when nothing listens (ADR-1639).
        if (!Metrics.Encode.IsEnabled)
            return EncodeTokenAsync(parameters, cancellationToken);

        return EncodeMeasuredAsync(parameters, cancellationToken);
    }

    /// <summary>
    /// Encodes a JWT and records the encoding's duration and span. The span starts inside this asynchronous method, so
    /// the caller's current activity is the same before and after the call.
    /// </summary>
    /// <param name="parameters">The parameters of the encoding.</param>
    /// <param name="cancellationToken">The token to cancel the encoding.</param>
    /// <returns>The encoded token.</returns>
    private async ValueTask<string> EncodeMeasuredAsync(
        JwtEncodingParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var algorithm = GetAlgorithmTag(parameters);
        var measurement = Metrics.Encode.Start(algorithm);
        string token;
        try
        {
            token = await EncodeTokenAsync(parameters, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            measurement.RecordException(exception, failureCode: null, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return token;
    }

    /// <summary>
    /// Gets the attribute value for the algorithm of an encoding's outermost header: the key management algorithm of an
    /// encrypted token, and otherwise the signature algorithm.
    /// </summary>
    /// <param name="parameters">The parameters of the encoding, or <see langword="null"/>, which the encoding itself
    /// reports.</param>
    /// <returns>The registered algorithm's code, or <see cref="JwtMetrics.Other"/>.</returns>
    private string GetAlgorithmTag(JwtEncodingParameters? parameters)
    {
        var code = parameters?.EncryptionCredentials?.KeyManagementAlgorithm.Code
            ?? parameters?.SigningCredentials?.SignatureAlgorithm.Code;
        var algorithms = AlgorithmCollectionProvider.Collection;
        return JwtMetrics.GetAlgorithmTag(algorithms, code);
    }

    /// <summary>
    /// Encodes a JWT: signs its payload, encrypts it, or signs it and encloses the signed token in an encrypted one.
    /// </summary>
    /// <param name="parameters">The parameters of the encoding.</param>
    /// <param name="cancellationToken">The token to cancel the encoding.</param>
    /// <returns>The encoded token.</returns>
    private async ValueTask<string> EncodeTokenAsync(
        JwtEncodingParameters parameters,
        CancellationToken cancellationToken
    )
    {
        // The JOSE serializer writes x5c from the signing key; the parameters are refused before anything is signed.
        // See ADR-1681.
        if (
            parameters.IncludeCertificateChain
            && parameters.SigningCredentials?.SecretKey
                is not AsymmetricSecretKey { CertificateRawData: not null }
        )
            throw new ArgumentException(
                "The certificate chain needs a signing key that carries its certificate.",
                nameof(parameters)
            );

        object payload = GetEffectivePayload(parameters);

        switch (parameters.SigningCredentials, parameters.EncryptionCredentials)
        {
            case ({ } signingCredentials, null):
            {
                var signingEncoder = CreateSigningEncoder(parameters, signingCredentials);
                return await signingEncoder
                    .EncodeAsync(payload, cancellationToken)
                    .ConfigureAwait(false);
            }

            case (null, { } encryptionCredentials):
            {
                var encryptionEncoder = CreateEncryptionEncoder(
                    parameters,
                    encryptionCredentials,
                    isNested: false
                );
                return await encryptionEncoder
                    .EncodeAsync(payload, cancellationToken)
                    .ConfigureAwait(false);
            }

            case ({ } signingCredentials, { } encryptionCredentials):
            {
                // The signed token is the plaintext of the enclosing JWE, so it is signed into a sensitive buffer and
                // never becomes a string (ADR-1693).
                using var signedToken = BufferFactory.CreateContiguousBufferWriter<char>(
                    isSensitive: true
                );
                var signingEncoder = CreateSigningEncoder(parameters, signingCredentials);
                await signingEncoder
                    .EncodeAsync(signedToken, payload, cancellationToken)
                    .ConfigureAwait(false);

                var encryptionEncoder = CreateEncryptionEncoder(
                    parameters,
                    encryptionCredentials,
                    isNested: true
                );
                return await encryptionEncoder
                    .EncodeAsync(signedToken.WrittenMemory, cancellationToken)
                    .ConfigureAwait(false);
            }

            default:
                throw new ArgumentException(
                    "Both SigningOptions and EncryptingOptions cannot be null.",
                    nameof(parameters)
                );
        }
    }

    /// <summary>
    /// Creates the encoder that signs a token with the signing credentials of the parameters.
    /// </summary>
    /// <param name="parameters">The parameters of the encoding.</param>
    /// <param name="signingCredentials">The signing credentials of <paramref name="parameters"/>.</param>
    /// <returns>The encoder.</returns>
    private JoseEncoder CreateSigningEncoder(
        JwtEncodingParameters parameters,
        JoseSigningCredentials signingCredentials
    )
    {
        var signatureOptions = new JoseSignatureOptions(signingCredentials)
        {
            TokenType = parameters.TokenType,
            AddKeyIdHeader = parameters.AddKeyIdHeader,
            IncludeCertificateChain = parameters.IncludeCertificateChain,
            ProtectedHeaders = parameters.ExtraSignatureHeaderClaims,
        };
        var signingOptions = new JoseSigningOptions(signatureOptions);
        return JoseSerializer.CreateEncoder(signingOptions);
    }

    /// <summary>
    /// Creates the encoder that encrypts a token with the encryption credentials of the parameters.
    /// </summary>
    /// <param name="parameters">The parameters of the encoding.</param>
    /// <param name="encryptionCredentials">The encryption credentials of <paramref name="parameters"/>.</param>
    /// <param name="isNested">Whether the encrypted content is a signed token.</param>
    /// <returns>The encoder.</returns>
    private JoseEncoder CreateEncryptionEncoder(
        JwtEncodingParameters parameters,
        JoseEncryptionCredentials encryptionCredentials,
        bool isNested
    )
    {
        var keyManagementCredentials = new JoseKeyManagementCredentials(
            encryptionCredentials.SecretKey,
            encryptionCredentials.KeyManagementAlgorithm
        );
        var recipient = new JoseRecipientOptions(keyManagementCredentials)
        {
            AddKeyIdHeader = parameters.AddKeyIdHeader,
        };

        var encryptingOptions = new JoseEncryptionOptions(
            encryptionCredentials.AuthenticatedEncryptionAlgorithm
        )
        {
            CompressionAlgorithm = encryptionCredentials.CompressionAlgorithm,
            TokenType = parameters.TokenType,
            ProtectedHeaders = GetEncryptionHeaders(parameters, isNested),
            Recipients = [recipient],
        };
        return JoseSerializer.CreateEncoder(encryptingOptions);
    }

    // RFC 7519 §5.2: the JWE that encloses a signed JWT (a Nested JWT) must carry a 'cty' of 'JWT', which is how a
    // recipient knows its content is itself a JWT to validate.
    private static IReadOnlyDictionary<string, object>? GetEncryptionHeaders(
        JwtEncodingParameters parameters,
        bool isNested
    )
    {
        var extraHeaders = parameters.ExtraEncryptionHeaderClaims;
        if (!isNested)
            return extraHeaders;

        var headers = extraHeaders is null
            ? new Dictionary<string, object>(StringComparer.Ordinal)
            : new Dictionary<string, object>(extraHeaders, StringComparer.Ordinal);

        headers[JoseClaimNames.Header.Cty] = JoseTokenTypes.Jwt;

        return headers;
    }

    private Dictionary<string, object> GetEffectivePayload(JwtEncodingParameters parameters)
    {
        var payload = new Dictionary<string, object>(StringComparer.Ordinal);

        ProcessSubjectClaims(payload, parameters.SubjectClaims);

        ProcessExtraPayloadClaims(payload, parameters.ExtraPayloadClaims);

        ProcessRequestClaims(payload, parameters);

        if (parameters.EnsureTokenLifetime)
        {
            ProcessTokenLifetime(payload);
        }

        return payload;
    }

    private static void ProcessSubjectClaims(
        Dictionary<string, object> payload,
        IEnumerable<Claim>? subjectClaims
    )
    {
        if (subjectClaims is null)
            return;

        foreach (var claim in subjectClaims)
        {
            var nativeValue = ClaimValueMapper.ToJsonValue(claim);

            // ClaimsIdentity may contain duplicate claims. If we encounter a duplicate claim,
            // we need to convert the duplicate values into a collection.

            if (payload.TryGetValue(claim.Type, out var existingValue))
            {
                if (existingValue is ICollection<object> existingCollection)
                {
                    existingCollection.Add(nativeValue);
                }
                else
                {
                    payload[claim.Type] = new HashSet<object> { existingValue, nativeValue };
                }
            }
            else
            {
                payload[claim.Type] = nativeValue;
            }
        }
    }

    private static void ProcessExtraPayloadClaims(
        Dictionary<string, object> payload,
        IReadOnlyDictionary<string, object>? extraClaims
    )
    {
        if (extraClaims is null)
            return;

        foreach (var (key, value) in extraClaims)
        {
            payload[key] = value;
        }
    }

    private static void ProcessRequestClaims(
        Dictionary<string, object> payload,
        JwtEncodingParameters parameters
    )
    {
        if (!string.IsNullOrEmpty(parameters.Issuer))
        {
            payload[JoseClaimNames.Payload.Iss] = parameters.Issuer;
        }

        if (!StringValues.IsNullOrEmpty(parameters.Audience))
        {
            payload[JoseClaimNames.Payload.Aud] =
                parameters.Audience.Count == 1
                    ? parameters.Audience.ToString()
                    : parameters.Audience.ToArray();
        }

        if (parameters.IssuedAt.HasValue)
        {
            payload[JoseClaimNames.Payload.Iat] = parameters.IssuedAt.Value.ToUnixTimeSeconds();
        }

        if (parameters.NotBefore.HasValue)
        {
            payload[JoseClaimNames.Payload.Nbf] = parameters.NotBefore.Value.ToUnixTimeSeconds();
        }

        if (parameters.Expires.HasValue)
        {
            payload[JoseClaimNames.Payload.Exp] = parameters.Expires.Value.ToUnixTimeSeconds();
        }

        if (parameters.StatusListReference is { } reference)
        {
            payload[JoseClaimNames.Payload.Status] = reference.ToStatusClaim();
        }
    }

    private void ProcessTokenLifetime(Dictionary<string, object> payload)
    {
        if (!Options.EnsureTokenLifetime)
            return;

        DateTimeOffset issuedAt;
        if (
            payload.TryGetValue<long>(JoseClaimNames.Payload.Iat, out var iat)
            && DateCoercion.TryFromNumericDate(iat, out var suppliedIssuedAt)
        )
        {
            issuedAt = suppliedIssuedAt;
        }
        else
        {
            issuedAt = TimeProvider.GetUtcNowWithPrecisionInSeconds();
            payload[JoseClaimNames.Payload.Iat] = issuedAt.ToUnixTimeSeconds();
        }

        if (!payload.ContainsKey(JoseClaimNames.Payload.Nbf))
        {
            payload[JoseClaimNames.Payload.Nbf] = issuedAt.ToUnixTimeSeconds();
        }

        if (!payload.ContainsKey(JoseClaimNames.Payload.Exp))
        {
            var expires = issuedAt + Options.DefaultTokenLifetime;
            payload[JoseClaimNames.Payload.Exp] = expires.ToUnixTimeSeconds();
        }
    }
}
