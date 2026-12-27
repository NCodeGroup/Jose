// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Jose.Algorithms;
using NCode.Jose.Algorithms.Compression;
using NCode.Secrets.Keys;

namespace NCode.Jose;

partial class JoseSerializer
{
    /// <summary>
    /// The message of every failure to decrypt a JWE that depends on its encrypted key, ciphertext or tag, so a failed
    /// key unwrap reads exactly like a failed authentication tag (RFC 7516 §11.5).
    /// </summary>
    internal const string JweDecryptionFailedMessage = "Failed to decrypt the JWE.";

    /// <summary>
    /// Unwraps the content encryption key (CEK) asynchronously, so a key that a key management service holds can unwrap
    /// it, and substitutes random bytes for it when the encrypted key cannot be unwrapped to a key of the required
    /// length, so the decryption fails at the authentication tag like any tampered JWE and a recipient never reveals a
    /// format, padding or length error of the encrypted key (RFC 7516 §11.5). A key whose type, size or curve the
    /// algorithm doesn't accept is refused first, with a <see cref="JoseInvalidAlgorithmException"/>, by a check that
    /// reads only the key and the algorithm. Any other exception, such as a transport failure of a key management
    /// service or cancellation, propagates.
    /// </summary>
    // See ADR-1700.
    private static async ValueTask UnwrapContentKeyOrSubstituteAsync(
        KeyManagementAlgorithm keyManagementAlgorithm,
        SecretKey secretKey,
        JsonElement header,
        ReadOnlyMemory<byte> encryptedKey,
        Memory<byte> contentKey,
        CancellationToken cancellationToken
    )
    {
        AssertKeyCompatible(keyManagementAlgorithm, secretKey);

        int bytesWritten;
        try
        {
            bytesWritten = await keyManagementAlgorithm
                .UnwrapKeyAsync(secretKey, header, encryptedKey, contentKey, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
            when (exception is CryptographicException or JoseException or ArgumentException)
        {
            bytesWritten = -1;
        }

        if (bytesWritten != contentKey.Length)
        {
            RandomNumberGenerator.Fill(contentKey.Span);
        }
    }

    /// <summary>
    /// Decrypts the JWE ciphertext and verifies its authentication tag, and reports every failure with one message and
    /// no inner exception, so the cause of a failure is never observable (RFC 7516 §11.5). An empty plaintext, which
    /// RFC 7516 allows and the tag authenticates, decrypts to zero bytes.
    /// </summary>
    /// <returns>The number of plaintext bytes written, zero for an empty plaintext.</returns>
    private static int DecryptContentOrThrow(
        AuthenticatedEncryptionAlgorithm authenticatedEncryptionAlgorithm,
        ReadOnlySpan<byte> contentKey,
        ReadOnlySpan<byte> initializationVector,
        ReadOnlySpan<byte> cipherText,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> authenticationTag,
        Span<byte> plainText
    )
    {
        bool decrypted;
        int bytesWritten;
        try
        {
            decrypted = authenticatedEncryptionAlgorithm.TryDecrypt(
                contentKey,
                initializationVector,
                cipherText,
                associatedData,
                authenticationTag,
                plainText,
                out bytesWritten
            );
        }
        catch (Exception exception)
            when (exception is CryptographicException or JoseException or ArgumentException)
        {
            decrypted = false;
            bytesWritten = 0;
        }

        if (!decrypted)
            throw new JoseEncryptionException(JweDecryptionFailedMessage);

        return bytesWritten;
    }

    /// <summary>
    /// Decompresses the decrypted JWE plaintext into the payload writer, writing at most
    /// <see cref="JoseSerializerOptions.MaxDecompressedSizeBytes"/> bytes, and reports a payload that decompresses to
    /// more, or that is not valid data for the compression algorithm, as a <see cref="JoseDecompressionException"/>.
    /// Decompression runs only after the authentication tag verifies, so its failure is not one that RFC 7516 §11.5
    /// asks to hide.
    /// </summary>
    /// <param name="compressionAlgorithm">The compression algorithm that the JWE's <c>zip</c> header parameter
    /// names.</param>
    /// <param name="plainText">The decrypted JWE plaintext, whose authentication tag has verified, which holds the
    /// compressed payload.</param>
    /// <param name="payloadWriter">The destination for the decompressed payload.</param>
    // See ADR-1611.
    private void DecompressPlainText(
        CompressionAlgorithm compressionAlgorithm,
        ReadOnlySpan<byte> plainText,
        IBufferWriter<byte> payloadWriter
    )
    {
        var maxSizeBytes = JoseSerializerOptions.MaxDecompressedSizeBytes;
        var limitWriter = new DecompressionLimitWriter(payloadWriter, maxSizeBytes);
        try
        {
            compressionAlgorithm.Decompress(plainText, limitWriter);
        }
        catch (InvalidDataException exception)
        {
            throw new JoseDecompressionException(
                "The decrypted JWE payload is not valid data for its compression algorithm.",
                exception
            );
        }
    }
}
