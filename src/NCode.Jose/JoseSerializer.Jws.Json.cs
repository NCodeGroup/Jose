// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics;
using System.Text.Json;
using NCode.Buffers;
using NCode.Disposables;

namespace NCode.Jose;

partial class JoseSerializer
{
    /// <summary>
    /// Signs a payload as a JWS in the JSON serialization and writes the token to a buffer. The token is built in a
    /// sensitive buffer first, since it carries the payload.
    /// </summary>
    /// <param name="tokenWriter">The buffer that receives the token.</param>
    /// <param name="payload">The payload to sign.</param>
    /// <param name="signingParameters">The signatures and serialization format of the token.</param>
    /// <param name="cancellationToken">The token to cancel the signing.</param>
    /// <returns>A task that completes when the token is written.</returns>
    private async ValueTask EncodeJsonJwsAsync(
        IBufferWriter<char> tokenWriter,
        ReadOnlyMemory<byte> payload,
        JoseSigningParameters signingParameters,
        CancellationToken cancellationToken
    )
    {
        /*
           JWS JSON Serialization (RFC 7515 §7.2)

           General:
           {
             "payload": "<BASE64URL(JWS Payload)>",
             "signatures": [
               { "protected": "<b64>", "header": { ... }, "signature": "<b64>" }, ...
             ]
           }

           Flattened:
           {
             "payload": "<BASE64URL(JWS Payload)>",
             "protected": "<b64>",
             "header": { ... },
             "signature": "<b64>"
           }
        */

        var format = signingParameters.Format;
        var signatures = signingParameters.Signatures;

        if (format == JoseSerializationFormat.Flattened && signatures.Count != 1)
            throw new JoseException(
                "The flattened JWS JSON serialization requires exactly one signature."
            );

        var encodePayload = signingParameters.EncodePayload;

        // the payload is shared by every signature, so it is only encoded once
        using var payloadLease = RentJwsPayloadChars(
            encodePayload,
            payload.Span,
            out var encodedPayload
        );

        // every signature is computed first, in order, because a signature may be awaited
        var signed = new List<(string EncodedHeader, string EncodedSignature)>(signatures.Count);
        foreach (var signature in signatures)
        {
            var signedSignature = await SignJwsSignatureAsync(
                    signature,
                    encodedPayload,
                    encodePayload,
                    cancellationToken
                )
                .ConfigureAwait(false);
            signed.Add(signedSignature);
        }

        // The token holds the payload, which may be a Nested JWT's plaintext, so it is sensitive (ADR-1693).
        using var jsonBuffer = BufferFactory.CreatePooledBufferWriter(isSensitive: true, 1024);

        using (var writer = new Utf8JsonWriter(jsonBuffer))
        {
            writer.WriteStartObject();

            if (!signingParameters.DetachPayload)
                writer.WriteString(JoseClaimNames.Json.Payload, encodedPayload.Span);

            if (format == JoseSerializationFormat.General)
            {
                writer.WritePropertyName(JoseClaimNames.Json.Signatures);
                writer.WriteStartArray();

                var index = 0;
                foreach (var signature in signatures)
                {
                    writer.WriteStartObject();
                    WriteJwsSignatureMembers(writer, signature, signed[index]);
                    writer.WriteEndObject();
                    index++;
                }

                writer.WriteEndArray();
            }
            else
            {
                var firstSignature = GetFirst(signatures);
                WriteJwsSignatureMembers(writer, firstSignature, signed[0]);
            }

            writer.WriteEndObject();
        }

        EncodeJose(b64: false, jsonBuffer.AsReadOnlySequence, tokenWriter);
    }

    private static IDisposable RentJwsPayloadChars(
        bool encodePayload,
        ReadOnlySpan<byte> payload,
        out ReadOnlyMemory<char> encodedPayload
    )
    {
        var byteCount = payload.Length;
        if (byteCount == 0)
        {
            encodedPayload = ReadOnlyMemory<char>.Empty;
            return Disposable.Empty;
        }

        var charCount = encodePayload
            ? BinaryTextEncoding.GetEncodedLength(byteCount, BinaryTextFormat.Base64UrlStrict)
            : SecureEncoding.UTF8.GetMaxCharCount(byteCount);

        var lease = BufferFactory.Rent(charCount, isSensitive: true, out Memory<char> buffer);
        try
        {
            int charsWritten;
            if (encodePayload)
            {
                var result = BinaryTextEncoding.TryEncode(
                    payload,
                    BinaryTextFormat.Base64UrlStrict,
                    buffer.Span,
                    out charsWritten
                );
                Debug.Assert(result);
            }
            else
            {
                charsWritten = SecureEncoding.UTF8.GetChars(payload, buffer.Span);
            }

            encodedPayload = buffer[..charsWritten];
            return lease;
        }
        catch
        {
            lease.Dispose();
            throw;
        }
    }

    private string EncodeJwsProtectedHeader(JoseSignatureParameters signature, bool encodePayload)
    {
        var (secretKey, signatureAlgorithm) = signature.SigningCredentials;

        var header = BuildJwsProtectedHeader(
            signature,
            signatureAlgorithm.Name,
            secretKey.KeyId,
            encodePayload
        );

        // RFC 7515 §7.2.1: the protected and the unprotected header of a signature must not share a name.
        ThrowIfHeadersShareName(header, signature.UnprotectedHeaders);

        // BASE64URL(UTF8(JWS Protected Header))
        using var headerLease = SerializeToUtf8(
            header,
            options: null,
            out ReadOnlySpan<byte> headerBytes
        );
        using var encodedHeaderLease = EncodeJose(b64: true, headerBytes, out var encodedHeader);
        return new string(encodedHeader);
    }

    private async ValueTask<(string EncodedHeader, string EncodedSignature)> SignJwsSignatureAsync(
        JoseSignatureParameters signature,
        ReadOnlyMemory<char> encodedPayload,
        bool encodePayload,
        CancellationToken cancellationToken
    )
    {
        var (secretKey, signatureAlgorithm) = signature.SigningCredentials;

        var encodedHeader = EncodeJwsProtectedHeader(signature, encodePayload);

        if (signatureAlgorithm.GetSignatureSizeBytes(secretKey.KeySizeBits) == 0)
            return (encodedHeader, string.Empty);

        using var inputLease = RentJwsSigningInput(
            encodedHeader,
            encodedPayload.Span,
            out var signingInput
        );

        var encodedSignature = await SignJwsAsync(
                secretKey,
                signatureAlgorithm,
                signingInput,
                cancellationToken
            )
            .ConfigureAwait(false);

        return (encodedHeader, encodedSignature);
    }

    private void WriteJwsSignatureMembers(
        Utf8JsonWriter writer,
        JoseSignatureParameters signature,
        (string EncodedHeader, string EncodedSignature) signed
    )
    {
        // "protected": BASE64URL(UTF8(JWS Protected Header))
        writer.WriteString(JoseClaimNames.Json.Protected, signed.EncodedHeader);

        // "header": JWS Unprotected Header (optional)
        if (signature.UnprotectedHeaders is not null)
        {
            writer.WritePropertyName(JoseClaimNames.Json.Header);
            WriteJsonHeaderObject(writer, signature.UnprotectedHeaders);
        }

        // "signature": BASE64URL(JWS Signature)
        writer.WriteString(JoseClaimNames.Json.Signature, signed.EncodedSignature);
    }

    /// <summary>
    /// Refuses a header parameter that two headers of a JOSE JSON serialization both name, since their names must be
    /// disjoint (RFC 7515 §7.2.1 and RFC 7516 §7.2.1), so no member of one header stands beside another of its name.
    /// </summary>
    /// <param name="header">One header, such as the protected header.</param>
    /// <param name="otherHeader">Another header, or <see langword="null"/> when there is none.</param>
    /// <exception cref="JoseException"><paramref name="otherHeader"/> names a parameter that
    /// <paramref name="header"/> names.</exception>
    private static void ThrowIfHeadersShareName(
        Dictionary<string, object> header,
        IEnumerable<KeyValuePair<string, object>>? otherHeader
    )
    {
        if (otherHeader is null)
            return;

        foreach (var (name, _) in otherHeader)
        {
            if (header.ContainsKey(name))
                throw CreateSharedHeaderNameException(name);
        }
    }

    /// <summary>
    /// Creates the exception that refuses a JOSE JSON serialization whose headers share a parameter's name.
    /// </summary>
    /// <param name="name">The name of the parameter that two headers name.</param>
    /// <returns>The exception, whose message names the parameter.</returns>
    private static JoseException CreateSharedHeaderNameException(string name) =>
        new(
            $"The '{name}' header parameter is in more than one header of the JOSE JSON serialization, whose headers must not share a name."
        );

    private void WriteJsonHeaderObject(
        Utf8JsonWriter writer,
        IEnumerable<KeyValuePair<string, object>> members
    )
    {
        if (members is not IReadOnlyDictionary<string, object> dictionary)
        {
            var copy = new Dictionary<string, object>();
            foreach (var (name, value) in members)
                copy.Add(name, value);

            dictionary = copy;
        }

        var typeInfo = GetJsonTypeInfo<IReadOnlyDictionary<string, object>>(
            JoseSerializerOptions.JsonSerializerOptions
        );
        JsonSerializer.Serialize(writer, dictionary, typeInfo);
    }
}
