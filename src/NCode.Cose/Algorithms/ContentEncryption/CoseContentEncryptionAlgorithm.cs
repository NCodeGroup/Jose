// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using NCode.Jose;
using NCode.Jose.Algorithms;

namespace NCode.Cose.Algorithms.ContentEncryption;

/// <summary>
/// Provides the content encryption that COSE has and JOSE doesn't, AES-CCM (RFC 9053 §4.2) over <see cref="AesCcm"/>
/// and ChaCha20/Poly1305 (§4.3) over <see cref="ChaCha20Poly1305"/>, each named as its COSE descriptor's
/// <c>JoseAlgorithmName</c>. It checks the sizes and turns a tag that doesn't verify into a
/// <see cref="JoseEncryptionException"/>, as the JOSE AES-GCM does. These algorithms are never in the JOSE algorithm
/// collection, so a JWE never accepts them.
/// The serializer fills each nonce with random bytes, so the AES-CCM algorithms with a 7-byte nonce, whose 56 bits
/// make a collision likely after about 2^28 messages under one key, suit only a key that encrypts far fewer, such as
/// the fresh content key of each <c>COSE_Encrypt</c>.
/// </summary>
/// <param name="name">The algorithm's name.</param>
/// <param name="keySizeBits">The key size, in bits.</param>
/// <param name="nonceSizeBytes">The nonce size, in bytes.</param>
/// <param name="tagSizeBits">The authentication tag size, in bits.</param>
/// <param name="primitive">The cryptographic primitive that does the work.</param>
// See ADR-1734.
internal sealed class CoseContentEncryptionAlgorithm(
    string name,
    int keySizeBits,
    int nonceSizeBytes,
    int tagSizeBits,
    CoseContentEncryptionAlgorithm.Primitive primitive
) : AuthenticatedEncryptionAlgorithm
{
    /// <summary>
    /// Identifies the cryptographic primitive that an algorithm uses.
    /// </summary>
    internal enum Primitive
    {
        /// <summary>
        /// AES-CCM, over <see cref="AesCcm"/>.
        /// </summary>
        AesCcm,

        /// <summary>
        /// ChaCha20/Poly1305, over <see cref="ChaCha20Poly1305"/>.
        /// </summary>
        ChaCha20Poly1305,
    }

    /// <summary>
    /// The size of the nonce, in bytes, of the AES-CCM algorithms whose length field has two bytes (L = 2).
    /// </summary>
    private const int CcmLongNonceSizeBytes = 13;

    /// <summary>
    /// The size of the nonce, in bytes, of the AES-CCM algorithms whose length field has eight bytes (L = 8).
    /// </summary>
    private const int CcmShortNonceSizeBytes = 7;

    /// <summary>
    /// The size of the nonce, in bytes, of ChaCha20/Poly1305.
    /// </summary>
    private const int ChaCha20Poly1305NonceSizeBytes = 12;

    /// <summary>
    /// The size of the AES block, in bytes, which holds the CCM flags, the nonce and the length field.
    /// </summary>
    private const int CcmBlockSizeBytes = 16;

    /// <summary>
    /// Gets the supported algorithms by their names.
    /// </summary>
    private static FrozenDictionary<string, CoseContentEncryptionAlgorithm> ByName { get; } =
        CreateSupported().ToFrozenDictionary(x => x.Name, StringComparer.Ordinal);

    /// <summary>
    /// Gets the cryptographic primitive that does the work.
    /// </summary>
    private Primitive Kind { get; } = primitive;

    /// <summary>
    /// Gets the longest plain text, in bytes, that the nonce size allows: CCM's length field has 15 minus the nonce
    /// size bytes, which limits the plain text to 2^(8 * (15 - nonce size)) - 1 bytes.
    /// </summary>
    private long MaxPlainTextLength { get; } =
        primitive == Primitive.AesCcm ? GetMaxCcmPlainTextLength(nonceSizeBytes) : long.MaxValue;

    /// <inheritdoc />
    public override string Name { get; } = name;

    /// <inheritdoc />
    public override int ContentKeySizeBytes { get; } = keySizeBits >> 3;

    /// <inheritdoc />
    public override int NonceSizeBytes { get; } = nonceSizeBytes;

    /// <inheritdoc />
    public override int AuthenticationTagSizeBytes { get; } = tagSizeBits >> 3;

    /// <summary>
    /// Gets the algorithm with a name, when the platform supports it.
    /// </summary>
    /// <param name="name">The descriptor's <c>JoseAlgorithmName</c>.</param>
    /// <param name="algorithm">The algorithm, when one has the name.</param>
    /// <returns><c>true</c> when an algorithm has the name and the platform supports it.</returns>
    public static bool TryGet(
        string name,
        [NotNullWhen(true)] out CoseContentEncryptionAlgorithm? algorithm
    ) => ByName.TryGetValue(name, out algorithm);

    /// <inheritdoc />
    public override int GetCipherTextSizeBytes(int plainTextSizeBytes) => plainTextSizeBytes;

    /// <inheritdoc />
    public override int GetMaxPlainTextSizeBytes(int cipherTextSizeBytes) => cipherTextSizeBytes;

    /// <inheritdoc />
    public override void Encrypt(
        ReadOnlySpan<byte> cek,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plainText,
        ReadOnlySpan<byte> associatedData,
        Span<byte> cipherText,
        Span<byte> authenticationTag
    )
    {
        ValidateSizes(cek, nonce, authenticationTag);
        Require(cipherText.Length == plainText.Length, "cipher text", nameof(cipherText));
        if (plainText.Length > MaxPlainTextLength)
            throw new ArgumentException(
                "The specified plain text is too long for the nonce size of this cryptographic algorithm.",
                nameof(plainText)
            );

        if (Kind == Primitive.ChaCha20Poly1305)
        {
            using var chaCha = new ChaCha20Poly1305(cek);
            chaCha.Encrypt(nonce, plainText, cipherText, authenticationTag, associatedData);
        }
        else
        {
            using var aes = new AesCcm(cek);
            aes.Encrypt(nonce, plainText, cipherText, authenticationTag, associatedData);
        }
    }

    /// <inheritdoc />
    public override bool TryDecrypt(
        ReadOnlySpan<byte> cek,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> cipherText,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> authenticationTag,
        Span<byte> plainText,
        out int bytesWritten
    )
    {
        bytesWritten = 0;
        if (plainText.Length != cipherText.Length)
            return false;

        ValidateSizes(cek, nonce, authenticationTag);
        try
        {
            if (Kind == Primitive.ChaCha20Poly1305)
            {
                using var chaCha = new ChaCha20Poly1305(cek);
                chaCha.Decrypt(nonce, cipherText, authenticationTag, plainText, associatedData);
            }
            else
            {
                using var aes = new AesCcm(cek);
                aes.Decrypt(nonce, cipherText, authenticationTag, plainText, associatedData);
            }
        }
        catch (CryptographicException exception)
        {
            throw new JoseEncryptionException("Failed to decrypt the ciphertext.", exception);
        }

        bytesWritten = cipherText.Length;
        return true;
    }

    /// <summary>
    /// Creates the algorithms the platform supports.
    /// </summary>
    /// <returns>The algorithms.</returns>
    private static IEnumerable<CoseContentEncryptionAlgorithm> CreateSupported()
    {
        if (AesCcm.IsSupported)
        {
            yield return new(
                CoseAlgorithms.AesCcm16Tag64Key128.JoseAlgorithmName,
                128,
                CcmLongNonceSizeBytes,
                64,
                Primitive.AesCcm
            );
            yield return new(
                CoseAlgorithms.AesCcm16Tag64Key256.JoseAlgorithmName,
                256,
                CcmLongNonceSizeBytes,
                64,
                Primitive.AesCcm
            );
            yield return new(
                CoseAlgorithms.AesCcm64Tag64Key128.JoseAlgorithmName,
                128,
                CcmShortNonceSizeBytes,
                64,
                Primitive.AesCcm
            );
            yield return new(
                CoseAlgorithms.AesCcm64Tag64Key256.JoseAlgorithmName,
                256,
                CcmShortNonceSizeBytes,
                64,
                Primitive.AesCcm
            );
            yield return new(
                CoseAlgorithms.AesCcm16Tag128Key128.JoseAlgorithmName,
                128,
                CcmLongNonceSizeBytes,
                128,
                Primitive.AesCcm
            );
            yield return new(
                CoseAlgorithms.AesCcm16Tag128Key256.JoseAlgorithmName,
                256,
                CcmLongNonceSizeBytes,
                128,
                Primitive.AesCcm
            );
            yield return new(
                CoseAlgorithms.AesCcm64Tag128Key128.JoseAlgorithmName,
                128,
                CcmShortNonceSizeBytes,
                128,
                Primitive.AesCcm
            );
            yield return new(
                CoseAlgorithms.AesCcm64Tag128Key256.JoseAlgorithmName,
                256,
                CcmShortNonceSizeBytes,
                128,
                Primitive.AesCcm
            );
        }

        if (ChaCha20Poly1305.IsSupported)
            yield return new(
                CoseAlgorithms.ChaCha20Poly1305.JoseAlgorithmName,
                256,
                ChaCha20Poly1305NonceSizeBytes,
                128,
                Primitive.ChaCha20Poly1305
            );
    }

    /// <summary>
    /// Gets the longest plain text that AES-CCM accepts with a nonce size.
    /// </summary>
    /// <param name="nonceSizeBytes">The nonce size, in bytes.</param>
    /// <returns>The longest plain text, in bytes, which is <see cref="long.MaxValue"/> when the length field has eight or more bytes.</returns>
    private static long GetMaxCcmPlainTextLength(int nonceSizeBytes)
    {
        var lengthFieldBits = 8 * (CcmBlockSizeBytes - 1 - nonceSizeBytes);
        return lengthFieldBits >= 63 ? long.MaxValue : (1L << lengthFieldBits) - 1;
    }

    /// <summary>
    /// Checks the sizes of the key, nonce and tag.
    /// </summary>
    /// <inheritdoc cref="Encrypt" />
    /// <exception cref="ArgumentException">A size doesn't suit the algorithm.</exception>
    private void ValidateSizes(
        ReadOnlySpan<byte> cek,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> authenticationTag
    )
    {
        Require(cek.Length == ContentKeySizeBytes, "content encryption key (CEK)", nameof(cek));
        Require(nonce.Length == NonceSizeBytes, "nonce", nameof(nonce));
        Require(
            authenticationTag.Length == AuthenticationTagSizeBytes,
            "authentication tag",
            nameof(authenticationTag)
        );
    }

    /// <summary>
    /// Throws an <see cref="ArgumentException"/> when a size doesn't suit the algorithm.
    /// </summary>
    /// <param name="valid"><c>true</c> when the size suits the algorithm.</param>
    /// <param name="what">What has the size.</param>
    /// <param name="parameter">The parameter's name.</param>
    private static void Require(bool valid, string what, string parameter)
    {
        if (!valid)
            throw new ArgumentException(
                $"The specified {what} does not have a valid size for this cryptographic algorithm.",
                parameter
            );
    }
}
