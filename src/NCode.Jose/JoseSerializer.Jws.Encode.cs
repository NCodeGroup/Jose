// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics;
using NCode.Buffers;
using NCode.Disposables;
using NCode.Jose.Algorithms;
using NCode.Jose.Encoders;
using NCode.Jose.Json;
using NCode.Secrets.Keys;

namespace NCode.Jose;

partial class JoseSerializer
{
    /// <inheritdoc />
    public JoseEncoder CreateEncoder(JoseSigningParameters signingParameters) =>
        new JoseSigningEncoder(this, signingParameters);

    /// <summary>
    /// Signs a payload as a JWS token in the serialization format the parameters name, and writes the token to a
    /// buffer.
    /// </summary>
    /// <param name="tokenWriter">The buffer that receives the token.</param>
    /// <param name="payload">The payload to sign.</param>
    /// <param name="signingParameters">The signatures and serialization format of the token.</param>
    /// <param name="cancellationToken">The token to cancel the signing.</param>
    /// <returns>A task that completes when the token is written.</returns>
    private async ValueTask EncodeJwsAsync(
        IBufferWriter<char> tokenWriter,
        ReadOnlyMemory<byte> payload,
        JoseSigningParameters signingParameters,
        CancellationToken cancellationToken
    )
    {
        if (signingParameters.Signatures.Count == 0)
            throw new JoseException("At least one signature is required to encode a JWS token.");

        // The serializer writes no JWS that it refuses to read (ADR-1694).
        if (signingParameters.Signatures.Count > JoseSerializerOptions.MaxSignatures)
            throw new JoseException(
                "The JWS would carry more signatures than the configured maximum."
            );

        switch (signingParameters.Format)
        {
            case JoseSerializationFormat.Compact:
                await EncodeCompactJwsAsync(
                        tokenWriter,
                        payload,
                        signingParameters,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                break;

            case JoseSerializationFormat.Flattened:
            case JoseSerializationFormat.General:
                await EncodeJsonJwsAsync(tokenWriter, payload, signingParameters, cancellationToken)
                    .ConfigureAwait(false);
                break;

            default:
                throw new JoseException(
                    $"The '{signingParameters.Format}' serialization format is not supported for JWS tokens."
                );
        }
    }

    private async ValueTask EncodeCompactJwsAsync(
        IBufferWriter<char> tokenWriter,
        ReadOnlyMemory<byte> payload,
        JoseSigningParameters signingParameters,
        CancellationToken cancellationToken
    )
    {
        /*
              BASE64URL(UTF8(JWS Protected Header)) || '.' ||
              BASE64URL(JWS Payload) || '.' ||
              BASE64URL(JWS Signature)
        */

        if (signingParameters.Signatures.Count != 1)
            throw new JoseException(
                "The compact JWS serialization requires exactly one signature."
            );

        var signature = GetFirst(signingParameters.Signatures);
        if (signature.UnprotectedHeaders is not null)
            throw new JoseException(
                "The compact JWS serialization cannot carry an unprotected header."
            );

        var signatureCredentials = signature.SigningCredentials;
        var (secretKey, signatureAlgorithm) = signatureCredentials;

        var header = BuildJwsProtectedHeader(
            signature,
            signatureAlgorithm.Name,
            secretKey.KeyId,
            signingParameters.EncodePayload
        );

        // BASE64URL(UTF8(JWS Protected Header)) || '.'
        using var headerLease = SerializeToUtf8(header, options: null, out var headerBytes);
        var encodedHeaderPart = WriteCompactSegment(headerBytes, tokenWriter);

        // BASE64URL(JWS Payload) || '.'
        using var _ = EncodeJwsPayload(
            payload.Span,
            tokenWriter,
            signingParameters,
            out var encodedPayloadPart
        );

        // BASE64URL(JWS Signature)
        if (signatureAlgorithm.GetSignatureSizeBytes(secretKey.KeySizeBits) == 0)
            return;

        // the signing input is complete before the signature is awaited, so no span crosses the await
        using var inputLease = RentJwsSigningInput(
            encodedHeaderPart[..^1],
            encodedPayloadPart,
            out var signingInput
        );

        var encodedSignature = await SignJwsAsync(
                secretKey,
                signatureAlgorithm,
                signingInput,
                cancellationToken
            )
            .ConfigureAwait(false);

        WriteCompactSegment(encodedSignature, tokenWriter, addDot: false);
    }

    private static Dictionary<string, object> BuildJwsProtectedHeader(
        JoseSignatureParameters signature,
        string algorithmName,
        string? keyId,
        bool encodePayload
    )
    {
        var protectedHeaders = signature.ProtectedHeaders;
        var header =
            protectedHeaders != null
                ? new Dictionary<string, object>(protectedHeaders)
                : new Dictionary<string, object>();

        var tokenType = signature.TokenType;
        if (!string.IsNullOrEmpty(tokenType))
            header[JoseClaimNames.Header.Typ] = tokenType;

        if (!string.IsNullOrEmpty(algorithmName))
            header[JoseClaimNames.Header.Alg] = algorithmName;

        if (!string.IsNullOrEmpty(keyId) && signature.AddKeyIdHeader)
            header[JoseClaimNames.Header.Kid] = keyId;

        if (signature.IncludeCertificateChain)
        {
            var secretKey = signature.SigningCredentials.SecretKey;
            header[JoseClaimNames.Header.X5c] = CreateCertificateChain(secretKey);
        }

        if (!encodePayload)
        {
            var critical = new HashSet<string> { JoseClaimNames.Header.B64 };
            if (
                header.TryGetValue<IEnumerable<string>>(
                    JoseClaimNames.Header.Crit,
                    out var existing
                )
            )
            {
                critical.UnionWith(existing);
            }

            header[JoseClaimNames.Header.B64] = false;
            header[JoseClaimNames.Header.Crit] = critical;
        }

        return header;
    }

    /// <summary>
    /// Creates the value of the <c>x5c</c> header parameter from a signing key's certificates: the key's certificate,
    /// then the certificates of its issuers, each as the base64 of its DER (RFC 7515 §4.1.6).
    /// </summary>
    /// <param name="secretKey">The signing key, which must carry its certificate.</param>
    /// <returns>The certificates, the key's certificate first.</returns>
    /// <exception cref="JoseException">The key carries no certificate.</exception>
    // See ADR-1681.
    private static string[] CreateCertificateChain(SecretKey secretKey)
    {
        if (
            secretKey
            is not AsymmetricSecretKey { CertificateRawData: { } certificate } asymmetricKey
        )
            throw new JoseException(
                "The x5c header parameter needs a signing key that carries its certificate."
            );

        var issuerCertificates = asymmetricKey.IssuerCertificatesRawData;
        var chain = new string[1 + issuerCertificates.Count];
        chain[0] = BinaryTextEncoding.EncodeToString(certificate.Span, BinaryTextFormat.Base64);
        for (var index = 0; index < issuerCertificates.Count; index++)
        {
            var issuerCertificate = issuerCertificates[index];
            chain[index + 1] = BinaryTextEncoding.EncodeToString(
                issuerCertificate.Span,
                BinaryTextFormat.Base64
            );
        }

        return chain;
    }

    /// <summary>
    /// Encodes the payload of a JWS, as base64url text or as the text of its UTF-8 characters. The encoded payload goes
    /// to the token's writer or, when the token detaches it, to a sensitive rental.
    /// </summary>
    /// <param name="payload">The payload to encode.</param>
    /// <param name="tokenWriter">The buffer that receives the token.</param>
    /// <param name="signingParameters">The parameters of the JWS.</param>
    /// <param name="encodedPayloadPart">The encoded payload, without the dot that follows it.</param>
    /// <returns>The lease of the rental that holds a detached payload, which does nothing when the token's writer holds
    /// the payload.</returns>
    private static IDisposable EncodeJwsPayload(
        ReadOnlySpan<byte> payload,
        IBufferWriter<char> tokenWriter,
        JoseSigningParameters signingParameters,
        out ReadOnlySpan<char> encodedPayloadPart
    )
    {
        var payloadCharCount = signingParameters.EncodePayload
            ? BinaryTextEncoding.GetEncodedLength(payload.Length, BinaryTextFormat.Base64UrlStrict)
            : SecureEncoding.UTF8.GetCharCount(payload);

        IDisposable owner;
        Span<char> workingPayload;
        int payloadCharsWritten;

        if (signingParameters.DetachPayload)
        {
            // A JWS payload may be a Nested JWT's plaintext, so it is rented as sensitive (ADR-1693).
            owner = BufferFactory.Rent<char>(
                payloadCharCount,
                isSensitive: true,
                out workingPayload
            );
        }
        else
        {
            workingPayload = tokenWriter.GetSpan(payloadCharCount + 1); // with dot
            owner = Disposable.Empty;
        }

        if (signingParameters.EncodePayload)
        {
            var result = BinaryTextEncoding.TryEncode(
                payload,
                BinaryTextFormat.Base64UrlStrict,
                workingPayload,
                out payloadCharsWritten
            );
            Debug.Assert(result && payloadCharsWritten == payloadCharCount);
        }
        else
        {
            payloadCharsWritten = SecureEncoding.UTF8.GetChars(payload, workingPayload);
            Debug.Assert(payloadCharsWritten == payloadCharCount);
        }

        if (signingParameters.DetachPayload)
        {
            var span = tokenWriter.GetSpan(1);
            span[0] = '.';
            tokenWriter.Advance(1);
        }
        else
        {
            workingPayload[payloadCharsWritten] = '.';
            tokenWriter.Advance(payloadCharsWritten + 1); // with dot
        }

        encodedPayloadPart = workingPayload[..payloadCharsWritten]; // without dot
        return owner;
    }

    /// <summary>
    /// Rents the signing input of a JWS, the encoded header, a dot and the payload, as bytes in a sensitive rental,
    /// since the payload may be a Nested JWT's plaintext.
    /// </summary>
    /// <param name="encodedHeader">The encoded protected header.</param>
    /// <param name="encodedPayload">The encoded payload.</param>
    /// <param name="signingInput">The signing input, which stays valid until the returned lease is disposed.</param>
    /// <returns>The lease that zeroes the signing input and returns it to the pool when it is disposed.</returns>
    private static IDisposable RentJwsSigningInput(
        ReadOnlySpan<char> encodedHeader,
        ReadOnlySpan<char> encodedPayload,
        out ReadOnlyMemory<byte> signingInput
    )
    {
        // Input Data for Signature
        // b64 true:  ASCII( BASE64URL(UTF8(JWS Protected Header)) || '.' || BASE64URL(JWS Payload) )
        // b64 false: ASCII( BASE64URL(UTF8(JWS Protected Header)) || '.' ) || UTF8(JWS Payload)

        var headerByteCount = SecureEncoding.ASCII.GetByteCount(encodedHeader);
        var payloadByteCount = SecureEncoding.UTF8.GetByteCount(encodedPayload);

        // The signing input holds the payload, which may be a Nested JWT's plaintext, so it is sensitive (ADR-1693).
        var inputByteCount = headerByteCount + 1 + payloadByteCount;
        var lease = BufferFactory.Rent(
            inputByteCount,
            isSensitive: true,
            out Memory<byte> inputData
        );

        try
        {
            var inputSpan = inputData.Span;

            var headerWritten = SecureEncoding.ASCII.GetBytes(encodedHeader, inputSpan);
            Debug.Assert(headerWritten == headerByteCount);

            inputSpan[headerByteCount] = (byte)'.';

            var payloadWritten = SecureEncoding.UTF8.GetBytes(
                encodedPayload,
                inputSpan[(headerByteCount + 1)..]
            );
            Debug.Assert(payloadWritten == payloadByteCount);
        }
        catch
        {
            lease.Dispose();
            throw;
        }

        signingInput = inputData;
        return lease;
    }

    private static async ValueTask<string> SignJwsAsync(
        SecretKey secretKey,
        SignatureAlgorithm signatureAlgorithm,
        ReadOnlyMemory<byte> signingInput,
        CancellationToken cancellationToken
    )
    {
        var signatureByteCount = signatureAlgorithm.GetSignatureSizeBytes(secretKey.KeySizeBits);
        using var signatureLease = BufferFactory.Rent(
            signatureByteCount,
            isSensitive: false,
            out Memory<byte> signatureBytes
        );

        var signatureBytesWritten = await signatureAlgorithm
            .SignAsync(secretKey, signingInput, signatureBytes, cancellationToken)
            .ConfigureAwait(false);
        Debug.Assert(signatureBytesWritten == signatureByteCount);

        return BinaryTextEncoding.EncodeToString(
            (ReadOnlySpan<byte>)signatureBytes.Span[..signatureBytesWritten],
            BinaryTextFormat.Base64UrlStrict
        );
    }
}
