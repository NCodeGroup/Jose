// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Algorithms.Compression;
using NCode.Jose.Encoders;
using NCode.Jose.Exceptions;
using NCode.Jose.Json;
using NCode.Secrets.Keys;
using Nerdbank.Streams;

namespace NCode.Jose;

partial class JoseSerializer
{
    private KeyManagementAlgorithm GetKeyManagementAlgorithm(string code) =>
        !AlgorithmCollection.TryGetKeyManagementAlgorithm(code, out var algorithm)
            ? throw new JoseInvalidAlgorithmException(
                $"The `{code}` algorithm is not supported for key management."
            )
            : AssertEnabled(algorithm);

    private AuthenticatedEncryptionAlgorithm GetAuthenticatedEncryptionAlgorithm(string code) =>
        !AlgorithmCollection.TryGetAuthenticatedEncryptionAlgorithm(code, out var algorithm)
            ? throw new JoseInvalidAlgorithmException(
                $"The `{code}` algorithm is not supported for AEAD encryption."
            )
            : AssertEnabled(algorithm);

    private CompressionAlgorithm GetCompressionAlgorithm(string code) =>
        !AlgorithmCollection.TryGetCompressionAlgorithm(code, out var algorithm)
            ? throw new JoseInvalidAlgorithmException(
                $"The `{code}` algorithm is not supported for compression."
            )
            : AssertEnabled(algorithm);

    /// <inheritdoc />
    public JoseEncoder CreateEncoder(JoseEncryptionOptions encryptionOptions) =>
        new JoseEncryptionEncoder(this, encryptionOptions);

    /// <summary>
    /// Encrypts a payload as a JWE token in the serialization format the options name, and writes the token to a buffer.
    /// </summary>
    /// <param name="tokenWriter">The buffer that receives the token.</param>
    /// <param name="payload">The payload to encrypt.</param>
    /// <param name="encryptionOptions">The recipients, algorithms and serialization format of the token.</param>
    /// <param name="cancellationToken">The token to cancel the encryption.</param>
    /// <returns>A task that completes when the token is written.</returns>
    private ValueTask EncodeJweAsync(
        IBufferWriter<char> tokenWriter,
        ReadOnlyMemory<byte> payload,
        JoseEncryptionOptions encryptionOptions,
        CancellationToken cancellationToken
    )
    {
        // key wrapping and content encryption use local key material, so the encode completes synchronously
        cancellationToken.ThrowIfCancellationRequested();
        Encode(tokenWriter, payload.Span, encryptionOptions);
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Encrypts a payload as a JWE token in the serialization format the options name, and writes the token to a
    /// buffer.
    /// </summary>
    /// <param name="tokenWriter">The buffer that receives the token.</param>
    /// <param name="payload">The payload to encrypt.</param>
    /// <param name="encryptionOptions">The recipients, algorithms and serialization format of the token.</param>
    /// <exception cref="JoseException">The options name no recipient, or more recipients than
    /// <see cref="JoseSerializerOptions.MaxRecipients"/>, or a header of the caller's names <c>zip</c>.</exception>
    private void Encode(
        IBufferWriter<char> tokenWriter,
        ReadOnlySpan<byte> payload,
        JoseEncryptionOptions encryptionOptions
    )
    {
        if (encryptionOptions.Recipients.Count == 0)
            throw new JoseException("At least one recipient is required to encode a JWE token.");

        // The serializer writes no JWE that it refuses to read (ADR-1694).
        if (encryptionOptions.Recipients.Count > JoseSerializerOptions.MaxRecipients)
            throw new JoseException(
                "The JWE would carry more recipients than the configured maximum."
            );

        // RFC 7516 §4.1.3: 'zip' names the compression the payload carries and may occur only in the protected header,
        // so the serializer writes it from CompressionAlgorithm alone and refuses a caller's 'zip' before anything is
        // encrypted. See ADR-1688 decision 2.
        ThrowIfCallerNamesZip(encryptionOptions);

        switch (encryptionOptions.Format)
        {
            case JoseSerializationFormat.Compact:
                EncodeCompactJwe(tokenWriter, payload, encryptionOptions);
                break;

            case JoseSerializationFormat.Flattened:
            case JoseSerializationFormat.General:
                EncodeJsonJwe(tokenWriter, payload, encryptionOptions);
                break;

            default:
                throw new JoseException(
                    $"The '{encryptionOptions.Format}' serialization format is not supported for JWE tokens."
                );
        }
    }

    /// <summary>
    /// Refuses a JWE whose protected header, shared unprotected header or a recipient's header, as the caller gives
    /// them, names <c>zip</c>, which the serializer writes from
    /// <see cref="JoseEncryptionOptions.CompressionAlgorithm"/> alone.
    /// </summary>
    /// <param name="encryptionOptions">The options of the JWE to encode.</param>
    /// <exception cref="JoseException">A header the caller gives names <c>zip</c>.</exception>
    private static void ThrowIfCallerNamesZip(JoseEncryptionOptions encryptionOptions)
    {
        var namesZip =
            NamesZip(encryptionOptions.ProtectedHeaders)
            || NamesZip(encryptionOptions.SharedUnprotectedHeaders);
        foreach (var recipient in encryptionOptions.Recipients)
            namesZip |= NamesZip(recipient.Headers);

        if (namesZip)
            throw new JoseException(
                "The JWE would name 'zip' in a header the caller gives; the serializer writes 'zip' from CompressionAlgorithm alone."
            );
    }

    /// <summary>
    /// Tells whether a header names <c>zip</c>.
    /// </summary>
    /// <param name="header">The header, or <see langword="null"/> when there is none.</param>
    /// <returns><see langword="true"/> when <paramref name="header"/> has a member named <c>zip</c>; otherwise,
    /// <see langword="false"/>.</returns>
    private static bool NamesZip(IEnumerable<KeyValuePair<string, object>>? header)
    {
        if (header is null)
            return false;

        foreach (var (name, _) in header)
        {
            if (string.Equals(name, JoseClaimNames.Header.Zip, StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    private void EncodeCompactJwe(
        IBufferWriter<char> tokenWriter,
        ReadOnlySpan<byte> payload,
        JoseEncryptionOptions encryptionOptions
    )
    {
        if (encryptionOptions.Recipients.Count != 1)
            throw new JoseException(
                "The compact JWE serialization requires exactly one recipient."
            );

        if (encryptionOptions.SharedUnprotectedHeaders is not null)
            throw new JoseException(
                "The compact JWE serialization cannot carry a shared unprotected header."
            );

        if (encryptionOptions.AdditionalAuthenticatedData is not null)
            throw new JoseException(
                "The compact JWE serialization cannot carry additional authenticated data (AAD)."
            );

        var recipient = GetFirst(encryptionOptions.Recipients);
        var (secretKey, keyManagementAlgorithm) = recipient.KeyManagementCredentials;
        var authenticatedEncryptionAlgorithm = encryptionOptions.EncryptionAlgorithm;
        var compressionAlgorithm = encryptionOptions.CompressionAlgorithm;

        // the compact serialization has only one header, so the shared protected header and the single
        // recipient's key-management header are folded together
        var header = BuildJweProtectedHeader(encryptionOptions);
        MergeHeaders(header, recipient.Headers);
        header[JoseClaimNames.Header.Alg] = keyManagementAlgorithm.Code;

        var keyId = secretKey.KeyId;
        if (!string.IsNullOrEmpty(keyId) && recipient.AddKeyIdHeader)
            header[JoseClaimNames.Header.Kid] = keyId;

        var cekSizeBytes = authenticatedEncryptionAlgorithm.ContentKeySizeBytes;
        using var cekLease = BufferFactory.Rent(
            cekSizeBytes,
            isSensitive: true,
            out Span<byte> cek
        );

        using var encryptedCekBuffer = BufferFactory.CreatePooledBufferWriter(isSensitive: false);

        keyManagementAlgorithm.WrapNewKey(secretKey, header, cek, encryptedCekBuffer);

        var nonceSizeBytes = authenticatedEncryptionAlgorithm.NonceSizeBytes;
        var nonce =
            nonceSizeBytes <= JoseConstants.MaxStackAlloc
                ? stackalloc byte[nonceSizeBytes]
                : GC.AllocateUninitializedArray<byte>(nonceSizeBytes, pinned: false);

        RandomNumberGenerator.Fill(nonce);

        var tagSizeBytes = authenticatedEncryptionAlgorithm.AuthenticationTagSizeBytes;
        var tag =
            tagSizeBytes <= JoseConstants.MaxStackAlloc
                ? stackalloc byte[tagSizeBytes]
                : GC.AllocateUninitializedArray<byte>(tagSizeBytes, pinned: false);

        // compression must be done before associated data because compression modifies the header
        // and the header is used to derive the associated data
        using var plainTextLease = compressionAlgorithm.Compress(
            header,
            payload,
            out var plainText
        );
        using var headerLease = EncodeJose(b64: true, header, out var encodedHeader);
        using var aadLease = Encode(SecureEncoding.ASCII, encodedHeader, out var aad);

        var cipherTextSizeBytes = authenticatedEncryptionAlgorithm.GetCipherTextSizeBytes(
            plainText.Length
        );
        using var cipherTextLease = BufferFactory.Rent(
            cipherTextSizeBytes,
            isSensitive: false,
            out Span<byte> cipherText
        );
        authenticatedEncryptionAlgorithm.Encrypt(cek, nonce, plainText, aad, cipherText, tag);

        // BASE64URL(UTF8(JWE Protected Header)) || '.' ||
        WriteCompactSegment(encodedHeader, tokenWriter);

        // BASE64URL(JWE Encrypted Key) || '.' ||
        WriteCompactSegment(encryptedCekBuffer.AsReadOnlySequence, tokenWriter);

        // BASE64URL(JWE Initialization Vector) || '.' ||
        WriteCompactSegment(nonce, tokenWriter);

        // BASE64URL(JWE Ciphertext) || '.' ||
        WriteCompactSegment(cipherText, tokenWriter);

        // BASE64URL(JWE Authentication Tag)
        WriteCompactSegment(tag, tokenWriter, addDot: false);
    }

    private static Dictionary<string, object> BuildJweProtectedHeader(
        JoseEncryptionOptions encryptionOptions
    )
    {
        var protectedHeaders = encryptionOptions.ProtectedHeaders;
        var header =
            protectedHeaders != null
                ? new Dictionary<string, object>(protectedHeaders)
                : new Dictionary<string, object>();

        header[JoseClaimNames.Header.Enc] = encryptionOptions.EncryptionAlgorithm.Code;

        var tokenType = encryptionOptions.TokenType;
        if (!string.IsNullOrEmpty(tokenType))
            header[JoseClaimNames.Header.Typ] = tokenType;

        return header;
    }

    private static void MergeHeaders(
        Dictionary<string, object> target,
        IEnumerable<KeyValuePair<string, object>>? source
    )
    {
        if (source is null)
            return;

        foreach (var (key, value) in source)
            target[key] = value;
    }

    private async ValueTask DecryptJweAsync(
        CompactJwt compactJwt,
        SecretKey secretKey,
        IBufferWriter<byte> payloadBytes,
        CancellationToken cancellationToken
    )
    {
        Debug.Assert(compactJwt.ProtectionType == JoseProtectionTypes.Jwe);

        var segments = compactJwt.Segments;
        if (segments.Count != JweSegmentCount)
            throw new InvalidOperationException("Malformed JWE token.");

        var header = compactJwt.Header;

        if (
            !header.TryGetPropertyValue<string>(
                JoseClaimNames.Header.Alg,
                out var keyManagementAlgorithmCode
            )
        )
            throw new JoseException("The JWE header is missing the 'alg' field.");

        if (
            !header.TryGetPropertyValue<string>(
                JoseClaimNames.Header.Enc,
                out var authenticatedEncryptionAlgorithmCode
            )
        )
            throw new JoseException("The JWE header is missing the 'enc' field.");

        // Every binary segment is decoded before the unwrap, so a malformed token never reaches a key management
        // service.

        // JWE Encrypted Key
        using var encryptedKeyLease = DecodeBase64UrlToMemory(
            segments[1].Span,
            isSensitive: true,
            out var encryptedKeyBytes
        );

        // JWE Initialization Vector
        using var initializationVectorLease = DecodeBase64UrlToMemory(
            segments[2].Span,
            isSensitive: false,
            out var initializationVectorBytes
        );

        // JWE Ciphertext
        using var cipherTextLease = DecodeBase64UrlToMemory(
            segments[3].Span,
            isSensitive: false,
            out var cipherTextBytes
        );

        // JWE Authentication Tag
        using var authenticationTagLease = DecodeBase64UrlToMemory(
            segments[4].Span,
            isSensitive: false,
            out var authenticationTagBytes
        );

        var keyManagementAlgorithm = GetKeyManagementAlgorithm(keyManagementAlgorithmCode);
        var authenticatedEncryptionAlgorithm = GetAuthenticatedEncryptionAlgorithm(
            authenticatedEncryptionAlgorithmCode
        );

        var cekSizeBytes = authenticatedEncryptionAlgorithm.ContentKeySizeBytes;
        using var contentKeyLease = BufferFactory.Rent(
            cekSizeBytes,
            isSensitive: true,
            out Memory<byte> contentKey
        );

        await UnwrapContentKeyOrSubstituteAsync(
                keyManagementAlgorithm,
                secretKey,
                header,
                encryptedKeyBytes,
                contentKey,
                cancellationToken
            )
            .ConfigureAwait(false);

        DecryptJweContent(
            segments[0].Span,
            header,
            authenticatedEncryptionAlgorithm,
            contentKey.Span,
            initializationVectorBytes.Span,
            cipherTextBytes.Span,
            authenticationTagBytes.Span,
            payloadBytes
        );
    }

    private void DecryptJweContent(
        ReadOnlySpan<char> encodedProtectedHeader,
        JsonElement header,
        AuthenticatedEncryptionAlgorithm authenticatedEncryptionAlgorithm,
        ReadOnlySpan<byte> contentKey,
        ReadOnlySpan<byte> initializationVector,
        ReadOnlySpan<byte> cipherText,
        ReadOnlySpan<byte> authenticationTag,
        IBufferWriter<byte> payloadBytes
    )
    {
        /*
           14.  Compute the Encoded Protected Header value BASE64URL(UTF8(JWE
                Protected Header)).  If the JWE Protected Header is not present
                (which can only happen when using the JWE JSON Serialization and
                no "protected" member is present), let this value be the empty
                string.

           15.  Let the Additional Authenticated Data encryption parameter be
                ASCII(Encoded Protected Header).  However if a JWE AAD value is
                present (which can only be the case when using the JWE JSON
                Serialization), instead let the Additional Authenticated Data
                encryption parameter be ASCII(Encoded Protected Header || '.' ||
                BASE64URL(JWE AAD)).
        */

        using var associatedDataLease = Encode(
            SecureEncoding.ASCII,
            encodedProtectedHeader,
            out var associatedDataBytes
        );

        var plainTextSizeBytes = authenticatedEncryptionAlgorithm.GetMaxPlainTextSizeBytes(
            cipherText.Length
        );
        using var plainTextLease = BufferFactory.Rent(
            plainTextSizeBytes,
            isSensitive: true,
            out Span<byte> plainTextBytes
        );

        /*
           16.  Decrypt the JWE Ciphertext using the CEK, the JWE Initialization
                Vector, the Additional Authenticated Data value, and the JWE
                Authentication Tag (which is the Authentication Tag input to the
                calculation) using the specified content encryption algorithm,
                returning the decrypted plaintext and validating the JWE
                Authentication Tag in the manner specified for the algorithm,
                rejecting the input without emitting any decrypted output if the
                JWE Authentication Tag is incorrect.
        */

        var decryptBytesWritten = DecryptContentOrThrow(
            authenticatedEncryptionAlgorithm,
            contentKey,
            initializationVector,
            cipherText,
            associatedDataBytes,
            authenticationTag,
            plainTextBytes
        );

        if (decryptBytesWritten < plainTextSizeBytes)
            plainTextBytes = plainTextBytes[..decryptBytesWritten];

        /*
           17.  If a "zip" parameter was included, uncompress the decrypted
                plaintext using the specified compression algorithm.
        */

        if (
            header.TryGetPropertyValue<string>(
                JoseClaimNames.Header.Zip,
                out var compressionAlgorithmCode
            )
        )
        {
            var compressionAlgorithm = GetCompressionAlgorithm(compressionAlgorithmCode);
            DecompressPlainText(compressionAlgorithm, plainTextBytes, payloadBytes);
        }
        else
        {
            payloadBytes.Write(plainTextBytes);
        }
    }
}
