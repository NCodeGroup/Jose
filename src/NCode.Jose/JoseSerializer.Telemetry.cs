// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Text.Json;
using NCode.Jose.Telemetry;
using NCode.Secrets.Keys;

namespace NCode.Jose;

// Each operation checks once whether anything listens, and runs its old code when nothing does (ADR-1639).
partial class JoseSerializer
{
    /// <inheritdoc />
    public ValueTask DecodeAsync(
        JoseToken token,
        SecretKey secretKey,
        IBufferWriter<byte> payload,
        CancellationToken cancellationToken
    )
    {
        var isJwe = IsJwe(token);
        var recorder = isJwe ? Metrics.Decrypt : Metrics.Verify;
        if (!recorder.IsEnabled)
            return DecodeTokenAsync(token, secretKey, payload, cancellationToken);

        return DecodeMeasuredAsync(token, secretKey, payload, cancellationToken);
    }

    /// <summary>
    /// Decodes a token and records the operation's duration and span. The span starts inside this asynchronous
    /// method, so the caller's current activity is the same before and after the call.
    /// </summary>
    /// <param name="token">The token to verify or decrypt.</param>
    /// <param name="secretKey">The key that verifies or decrypts the token.</param>
    /// <param name="payload">The buffer that receives the payload.</param>
    /// <param name="cancellationToken">The token to cancel the decoding.</param>
    /// <returns>A task that completes when the payload is written.</returns>
    private async ValueTask DecodeMeasuredAsync(
        JoseToken token,
        SecretKey secretKey,
        IBufferWriter<byte> payload,
        CancellationToken cancellationToken
    )
    {
        var isJwe = token.ProtectionType == JoseProtectionTypes.Jwe;
        var recorder = isJwe ? Metrics.Decrypt : Metrics.Verify;
        var header = token.Header;
        var algorithmName = ReadHeaderString(header, JoseClaimNames.Header.Alg);
        var encryptionName = isJwe ? ReadHeaderString(header, JoseClaimNames.Header.Enc) : null;
        var algorithm = isJwe
            ? GetKeyManagementAlgorithmTag(algorithmName)
            : GetSignatureAlgorithmTag(algorithmName);
        var encryptionAlgorithm = isJwe ? GetEncryptionAlgorithmTag(encryptionName) : null;
        var measurement = recorder.Start(algorithm, encryptionAlgorithm);
        try
        {
            await DecodeTokenAsync(token, secretKey, payload, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            measurement.RecordException(exception, failureCode: null, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
    }

    /// <inheritdoc />
    public void VerifyJws(JoseToken token, SecretKey secretKey, ReadOnlySpan<byte> detachedPayload)
    {
        var recorder = Metrics.Verify;
        if (!recorder.IsEnabled)
        {
            VerifyJwsToken(token, secretKey, detachedPayload);
            return;
        }

        var algorithmName = ReadHeaderString(token.Header, JoseClaimNames.Header.Alg);
        var algorithm = GetSignatureAlgorithmTag(algorithmName);
        var measurement = recorder.Start(algorithm, encryptionAlgorithm: null);
        try
        {
            VerifyJwsToken(token, secretKey, detachedPayload);
        }
        catch (Exception exception)
        {
            measurement.RecordException(exception, failureCode: null, CancellationToken.None);
            throw;
        }

        measurement.RecordSuccess();
    }

    /// <summary>
    /// Signs a payload as a JWS token, and records the signing's duration and span when anything listens.
    /// </summary>
    /// <param name="tokenWriter">The buffer that receives the token.</param>
    /// <param name="payload">The payload to sign.</param>
    /// <param name="signingParameters">The signatures and serialization format of the token.</param>
    /// <param name="cancellationToken">The token to cancel the signing.</param>
    /// <returns>A task that completes when the token is written.</returns>
    internal ValueTask EncodeAsync(
        IBufferWriter<char> tokenWriter,
        ReadOnlyMemory<byte> payload,
        JoseSigningParameters signingParameters,
        CancellationToken cancellationToken
    )
    {
        var recorder = Metrics.Sign;
        if (!recorder.IsEnabled)
            return EncodeJwsAsync(tokenWriter, payload, signingParameters, cancellationToken);

        return EncodeJwsMeasuredAsync(tokenWriter, payload, signingParameters, cancellationToken);
    }

    /// <summary>
    /// Signs a payload as a JWS token and records the signing's duration and span. The span starts inside this
    /// asynchronous method, so the caller's current activity is the same before and after the call.
    /// </summary>
    /// <param name="tokenWriter">The buffer that receives the token.</param>
    /// <param name="payload">The payload to sign.</param>
    /// <param name="signingParameters">The signatures and serialization format of the token.</param>
    /// <param name="cancellationToken">The token to cancel the signing.</param>
    /// <returns>A task that completes when the token is written.</returns>
    private async ValueTask EncodeJwsMeasuredAsync(
        IBufferWriter<char> tokenWriter,
        ReadOnlyMemory<byte> payload,
        JoseSigningParameters signingParameters,
        CancellationToken cancellationToken
    )
    {
        var signature = GetFirstOrDefault(signingParameters.Signatures);
        var algorithmName = signature?.SigningCredentials.SignatureAlgorithm.Name;
        var algorithm = GetSignatureAlgorithmTag(algorithmName);
        var measurement = Metrics.Sign.Start(algorithm, encryptionAlgorithm: null);
        try
        {
            await EncodeJwsAsync(tokenWriter, payload, signingParameters, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            measurement.RecordException(exception, failureCode: null, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
    }

    /// <summary>
    /// Encrypts a payload as a JWE token, and records the encryption's duration and span when anything listens.
    /// </summary>
    /// <param name="tokenWriter">The buffer that receives the token.</param>
    /// <param name="payload">The payload to encrypt.</param>
    /// <param name="encryptionParameters">The recipients, algorithms and serialization format of the token.</param>
    /// <param name="cancellationToken">The token to cancel the encryption.</param>
    /// <returns>A task that completes when the token is written.</returns>
    internal ValueTask EncodeAsync(
        IBufferWriter<char> tokenWriter,
        ReadOnlyMemory<byte> payload,
        JoseEncryptionParameters encryptionParameters,
        CancellationToken cancellationToken
    )
    {
        var recorder = Metrics.Encrypt;
        if (!recorder.IsEnabled)
            return EncodeJweAsync(tokenWriter, payload, encryptionParameters, cancellationToken);

        return EncodeJweMeasuredAsync(
            tokenWriter,
            payload,
            encryptionParameters,
            cancellationToken
        );
    }

    /// <summary>
    /// Encrypts a payload as a JWE token and records the encryption's duration and span. The span starts inside this
    /// asynchronous method, so the caller's current activity is the same before and after the call.
    /// </summary>
    /// <param name="tokenWriter">The buffer that receives the token.</param>
    /// <param name="payload">The payload to encrypt.</param>
    /// <param name="encryptionParameters">The recipients, algorithms and serialization format of the token.</param>
    /// <param name="cancellationToken">The token to cancel the encryption.</param>
    /// <returns>A task that completes when the token is written.</returns>
    private async ValueTask EncodeJweMeasuredAsync(
        IBufferWriter<char> tokenWriter,
        ReadOnlyMemory<byte> payload,
        JoseEncryptionParameters encryptionParameters,
        CancellationToken cancellationToken
    )
    {
        var recipient = GetFirstOrDefault(encryptionParameters.Recipients);
        var algorithmName = recipient?.KeyManagementCredentials.KeyManagementAlgorithm.Name;
        var algorithm = GetKeyManagementAlgorithmTag(algorithmName);
        var encryptionName = encryptionParameters.EncryptionAlgorithm.Name;
        var encryptionAlgorithm = GetEncryptionAlgorithmTag(encryptionName);
        var measurement = Metrics.Encrypt.Start(algorithm, encryptionAlgorithm);
        try
        {
            await EncodeJweAsync(tokenWriter, payload, encryptionParameters, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            measurement.RecordException(exception, failureCode: null, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
    }

    /// <summary>
    /// Gets the attribute value for a signature algorithm name: the registered algorithm's name, or
    /// <see cref="JoseMetrics.Other"/> when no such algorithm is registered.
    /// </summary>
    private string GetSignatureAlgorithmTag(string? algorithmName) =>
        algorithmName is not null
        && AlgorithmCollection.TryGetSignatureAlgorithm(algorithmName, out var algorithm)
            ? algorithm.Name
            : JoseMetrics.Other;

    /// <summary>
    /// Gets the attribute value for a key management algorithm name: the registered algorithm's name, or
    /// <see cref="JoseMetrics.Other"/> when no such algorithm is registered.
    /// </summary>
    private string GetKeyManagementAlgorithmTag(string? algorithmName) =>
        algorithmName is not null
        && AlgorithmCollection.TryGetKeyManagementAlgorithm(algorithmName, out var algorithm)
            ? algorithm.Name
            : JoseMetrics.Other;

    /// <summary>
    /// Gets the attribute value for an encryption algorithm name: the registered algorithm's name, or
    /// <see cref="JoseMetrics.Other"/> when no such algorithm is registered.
    /// </summary>
    private string GetEncryptionAlgorithmTag(string? algorithmName) =>
        algorithmName is not null
        && AlgorithmCollection.TryGetAuthenticatedEncryptionAlgorithm(
            algorithmName,
            out var algorithm
        )
            ? algorithm.Name
            : JoseMetrics.Other;

    /// <summary>
    /// Determines whether a token is a JWE. A <see langword="null"/> token reads as a JWS, so that the asynchronous
    /// decoding faults its task with the exception, as it does for any other token it can't decode.
    /// </summary>
    /// <param name="token">The token to decode.</param>
    /// <returns><see langword="true"/> when the token is a JWE; otherwise, <see langword="false"/>.</returns>
    private static bool IsJwe(JoseToken token) => token?.ProtectionType == JoseProtectionTypes.Jwe;

    /// <summary>
    /// Reads a string member of a header, or <see langword="null"/> when the header lacks it or it isn't a string.
    /// </summary>
    private static string? ReadHeaderString(JsonElement header, string name) =>
        header.ValueKind == JsonValueKind.Object
        && header.TryGetProperty(name, out var value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
