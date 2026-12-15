// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose.Algorithms.Compression;
using NCode.Jose.Exceptions;

namespace NCode.Jose;

partial class JoseSerializer
{
    private void EncodeJsonJwe(
        IBufferWriter<char> tokenWriter,
        ReadOnlySpan<byte> payload,
        JoseEncryptionParameters encryptionParameters
    )
    {
        /*
           JWE JSON Serialization (RFC 7516 §7.2)

           General:
           {
             "protected": "<b64>",
             "unprotected": { ... },
             "recipients": [ { "header": { ... }, "encrypted_key": "<b64>" }, ... ],
             "aad": "<b64>",
             "iv": "<b64>",
             "ciphertext": "<b64>",
             "tag": "<b64>"
           }

           Flattened:
           {
             "protected": "<b64>",
             "unprotected": { ... },
             "header": { ... },
             "encrypted_key": "<b64>",
             "aad": "<b64>",
             "iv": "<b64>",
             "ciphertext": "<b64>",
             "tag": "<b64>"
           }
        */

        var format = encryptionParameters.Format;
        var recipients = encryptionParameters.Recipients;

        if (format == JoseSerializationFormat.Flattened && recipients.Count != 1)
            throw new JoseException(
                "The flattened JWE JSON serialization requires exactly one recipient."
            );

        var authenticatedEncryptionAlgorithm = encryptionParameters.EncryptionAlgorithm;
        var compressionAlgorithm = encryptionParameters.CompressionAlgorithm;
        var isMultiRecipient = recipients.Count > 1;

        // the zip header is added to this shared protected header by the compression step below
        var protectedHeader = BuildJweProtectedHeader(encryptionParameters);

        var cekSizeBytes = authenticatedEncryptionAlgorithm.ContentKeySizeBytes;

        // all recipients share a single content-encryption key (CEK), generated once here, and each recipient wraps
        // that same CEK with its own key-management algorithm; a single recipient's algorithm writes the CEK itself
        Span<byte> cek;
        using var cekLease = isMultiRecipient
            ? BufferFactory.RentRandom(cekSizeBytes, isSensitive: true, out cek)
            : BufferFactory.Rent(cekSizeBytes, isSensitive: true, out cek);

        var recipientHeaders = new List<Dictionary<string, object>>(recipients.Count);
        var encodedEncryptedKeys = new List<string>(recipients.Count);

        if (isMultiRecipient)
        {
            foreach (var recipient in recipients)
            {
                var (secretKey, keyManagementAlgorithm) = recipient.KeyManagementCredentials;

                if (!keyManagementAlgorithm.SupportsKeyWrapping)
                    throw new JoseException(
                        $"The '{keyManagementAlgorithm.Name}' key management algorithm derives the content "
                            + "encryption key directly and cannot be used with multiple recipients."
                    );

                var recipientHeader = BuildJweRecipientHeader(
                    recipient,
                    keyManagementAlgorithm.Name,
                    secretKey.KeyId
                );

                using var encryptedKeyBuffer = BufferFactory.CreateContiguousBufferWriter(
                    isSensitive: false
                );
                keyManagementAlgorithm.WrapKey(secretKey, recipientHeader, cek, encryptedKeyBuffer);

                var encodedEncryptedKey = BinaryTextEncoding.EncodeToString(
                    encryptedKeyBuffer.WrittenSpan,
                    BinaryTextFormat.Base64UrlStrict
                );
                encodedEncryptedKeys.Add(encodedEncryptedKey);
                recipientHeaders.Add(recipientHeader);
            }
        }
        else
        {
            var recipient = GetFirst(recipients);
            var (secretKey, keyManagementAlgorithm) = recipient.KeyManagementCredentials;

            var recipientHeader = BuildJweRecipientHeader(
                recipient,
                keyManagementAlgorithm.Name,
                secretKey.KeyId
            );

            // direct key-agreement algorithms (dir, ECDH-ES) read 'enc' from the header; it is removed afterwards
            // because 'enc' belongs in the shared protected header on the wire
            recipientHeader[JoseClaimNames.Header.Enc] = authenticatedEncryptionAlgorithm.Name;

            using var encryptedKeyBuffer = BufferFactory.CreateContiguousBufferWriter(
                isSensitive: false
            );
            keyManagementAlgorithm.WrapNewKey(secretKey, recipientHeader, cek, encryptedKeyBuffer);

            recipientHeader.Remove(JoseClaimNames.Header.Enc);

            var encodedEncryptedKey = BinaryTextEncoding.EncodeToString(
                encryptedKeyBuffer.WrittenSpan,
                BinaryTextFormat.Base64UrlStrict
            );
            encodedEncryptedKeys.Add(encodedEncryptedKey);
            recipientHeaders.Add(recipientHeader);
        }

        // compression modifies the shared protected header (adds 'zip'), so it must run before the header is encoded
        using var plainTextLease = compressionAlgorithm.Compress(
            protectedHeader,
            payload,
            out var plainText
        );

        // RFC 7516 §7.2.1: the protected, the shared unprotected and each recipient's header must not share a name.
        ThrowIfHeadersShareName(protectedHeader, encryptionParameters.SharedUnprotectedHeaders);
        foreach (var recipientHeader in recipientHeaders)
        {
            ThrowIfHeadersShareName(protectedHeader, recipientHeader);
            ThrowIfHeadersShareName(recipientHeader, encryptionParameters.SharedUnprotectedHeaders);
        }

        using var protectedLease = EncodeJose(b64: true, protectedHeader, out var encodedProtected);

        using var aadInputLease = BuildJweAssociatedData(
            encodedProtected,
            encryptionParameters.AdditionalAuthenticatedData,
            out var associatedData,
            out var encodedAad
        );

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

        var cipherTextSizeBytes = authenticatedEncryptionAlgorithm.GetCipherTextSizeBytes(
            plainText.Length
        );
        using var cipherTextLease = BufferFactory.Rent(
            cipherTextSizeBytes,
            isSensitive: false,
            out Span<byte> cipherText
        );
        authenticatedEncryptionAlgorithm.Encrypt(
            cek,
            nonce,
            plainText,
            associatedData,
            cipherText,
            tag
        );

        var encodedIv = BinaryTextEncoding.EncodeToString(nonce, BinaryTextFormat.Base64UrlStrict);
        var encodedTag = BinaryTextEncoding.EncodeToString(tag, BinaryTextFormat.Base64UrlStrict);
        var encodedCiphertext = BinaryTextEncoding.EncodeToString(
            (ReadOnlySpan<byte>)cipherText,
            BinaryTextFormat.Base64UrlStrict
        );

        using var jsonBuffer = BufferFactory.CreatePooledBufferWriter(isSensitive: false, 1024);

        using (var writer = new Utf8JsonWriter(jsonBuffer))
        {
            writer.WriteStartObject();

            writer.WriteString(JoseClaimNames.Json.Protected, encodedProtected);

            if (encryptionParameters.SharedUnprotectedHeaders is not null)
            {
                writer.WritePropertyName(JoseClaimNames.Json.Unprotected);
                WriteJsonHeaderObject(writer, encryptionParameters.SharedUnprotectedHeaders);
            }

            if (format == JoseSerializationFormat.General)
            {
                writer.WritePropertyName(JoseClaimNames.Json.Recipients);
                writer.WriteStartArray();

                for (var i = 0; i < recipientHeaders.Count; i++)
                {
                    writer.WriteStartObject();
                    WriteJweRecipientHeaderMember(writer, recipientHeaders[i]);
                    writer.WriteString(JoseClaimNames.Json.EncryptedKey, encodedEncryptedKeys[i]);
                    writer.WriteEndObject();
                }

                writer.WriteEndArray();
            }
            else
            {
                WriteJweRecipientHeaderMember(writer, recipientHeaders[0]);
                writer.WriteString(JoseClaimNames.Json.EncryptedKey, encodedEncryptedKeys[0]);
            }

            if (encodedAad is not null)
                writer.WriteString(JoseClaimNames.Json.Aad, encodedAad);

            writer.WriteString(JoseClaimNames.Json.Iv, encodedIv);
            writer.WriteString(JoseClaimNames.Json.Ciphertext, encodedCiphertext);
            writer.WriteString(JoseClaimNames.Json.Tag, encodedTag);

            writer.WriteEndObject();
        }

        EncodeJose(b64: false, jsonBuffer.AsReadOnlySequence, tokenWriter);
    }

    private static Dictionary<string, object> BuildJweRecipientHeader(
        JoseRecipientParameters recipient,
        string algorithmName,
        string? keyId
    )
    {
        var headers = recipient.Headers;
        var header =
            headers != null
                ? new Dictionary<string, object>(headers)
                : new Dictionary<string, object>();

        header[JoseClaimNames.Header.Alg] = algorithmName;

        if (!string.IsNullOrEmpty(keyId) && recipient.AddKeyIdHeader)
            header[JoseClaimNames.Header.Kid] = keyId;

        return header;
    }

    private void WriteJweRecipientHeaderMember(
        Utf8JsonWriter writer,
        Dictionary<string, object> recipientHeader
    )
    {
        if (recipientHeader.Count == 0)
            return;

        writer.WritePropertyName(JoseClaimNames.Json.Header);
        WriteJsonHeaderObject(writer, recipientHeader);
    }

    private static IDisposable BuildJweAssociatedData(
        ReadOnlySpan<char> encodedProtected,
        ReadOnlyMemory<byte>? additionalAuthenticatedData,
        out ReadOnlySpan<byte> associatedData,
        out string? encodedAad
    )
    {
        if (additionalAuthenticatedData is null)
        {
            encodedAad = null;
            return Encode(SecureEncoding.ASCII, encodedProtected, out associatedData);
        }

        encodedAad = BinaryTextEncoding.EncodeToString(
            additionalAuthenticatedData.Value.Span,
            BinaryTextFormat.Base64UrlStrict
        );
        var combined = string.Concat(encodedProtected, ".", encodedAad);
        var combinedSpan = combined.AsSpan();
        return Encode(SecureEncoding.ASCII, combinedSpan, out associatedData);
    }
}
