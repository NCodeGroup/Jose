// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Algorithms.AuthenticatedEncryption;

/// <summary>
/// Provides common implementation for all cryptographic authenticated encryption (AEAD) algorithms.
/// </summary>
internal abstract class CommonAuthenticatedEncryptionAlgorithm : AuthenticatedEncryptionAlgorithm
{
    /// <summary>
    /// Gets the size, in bits, of the content encryption key (CEK) that is supported by this authenticated encryption
    /// (AEAD) algorithm.
    /// </summary>
    protected internal virtual int ContentKeySizeBits => ContentKeySizeBytes << 3;

    /// <summary>
    /// Asserts that the specified parameters are valid according to their corresponding legal sizes.
    /// </summary>
    /// <param name="cek">Contains the content encryption key (CEK).</param>
    /// <param name="encrypt"><c>true</c> if the current operation is encryption; otherwise, <c>false</c> if the current
    /// operation is decryption.</param>
    /// <param name="nonce">The nonce associated with this message, which should be a unique value for every operation
    /// with the same key.</param>
    /// <param name="plainText">The content to encrypt.</param>
    /// <param name="cipherText">The byte array to receive the encrypted contents.</param>
    /// <param name="authenticationTag">The byte array to receive the generated authentication tag.</param>
    /// <exception cref="ArgumentException">Thrown when any of the validations fail.</exception>
    protected internal virtual void ValidateParameters(
        bool encrypt,
        ReadOnlySpan<byte> cek,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plainText,
        ReadOnlySpan<byte> cipherText,
        ReadOnlySpan<byte> authenticationTag
    )
    {
        // See ADR-1720: an AEAD algorithm takes one CEK size, so the check compares it directly.
        if (cek.Length << 3 != ContentKeySizeBits)
            throw new ArgumentException(
                "The specified content encryption key (CEK) does not have a valid size for this cryptographic algorithm.",
                nameof(cek)
            );

        if (nonce.Length != NonceSizeBytes)
            throw new ArgumentException(
                "The specified nonce does not have a valid size for this cryptographic algorithm.",
                nameof(nonce)
            );

        if (encrypt && cipherText.Length != GetCipherTextSizeBytes(plainText.Length))
            throw new ArgumentException(
                "The specified plain text and cipher text do not have a valid size for this cryptographic algorithm.",
                nameof(cipherText)
            );

        if (authenticationTag.Length != AuthenticationTagSizeBytes)
            throw new ArgumentException(
                "The specified authentication tag does not have a valid size for this cryptographic algorithm.",
                nameof(authenticationTag)
            );
    }
}
