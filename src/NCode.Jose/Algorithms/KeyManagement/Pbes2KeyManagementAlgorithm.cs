// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose.Exceptions;
using NCode.Jose.Json;
using NCode.Secrets.Keys;

namespace NCode.Jose.Algorithms.KeyManagement;

/// <summary>
/// Provides an implementation of <see cref="KeyManagementAlgorithm"/> that uses the <c>PBKDF2 with AES</c>
/// cryptographic algorithm for key management.
/// </summary>
/// <param name="aesKeyWrap">Provides the AES key wrap functionality.</param>
/// <param name="code">Contains a <see cref="string"/> value that uniquely identifies the cryptographic
/// algorithm.</param>
/// <param name="hashAlgorithmName">Contains a <see cref="HashAlgorithmName"/> value that specifies the type of hash
/// function to use.</param>
/// <param name="keySizeBits">Contains the size, in bits, of the derived key encryption key (KEK).</param>
/// <param name="defaultIterationCount">Contains the number of PBKDF2 iterations written to a header that names no
/// <c>p2c</c>, OWASP's count for the hash function.</param>
// See ADR-1692.
internal class Pbes2KeyManagementAlgorithm(
    IAesKeyWrap aesKeyWrap,
    string code,
    HashAlgorithmName hashAlgorithmName,
    int keySizeBits,
    int defaultIterationCount
) : CommonKeyManagementAlgorithm
{
    internal const int SaltInputSizeBytes = 12;

    // RFC 7518 §4.8.1.2 recommends at least 1000 iterations.
    internal const int MinIterationCount = 1000;

    private static IEnumerable<KeySizes> StaticKeyBitSizes { get; } =
    [new(minSize: 8, maxSize: int.MaxValue, skipSize: 8)];

    private static IReadOnlyList<AlgorithmKeyType> StaticKeyTypes { get; } =
    [new(typeof(SymmetricSecretKey), StaticKeyBitSizes)];

    private IAesKeyWrap AesKeyWrap { get; } = aesKeyWrap;

    /// <inheritdoc />
    public override string Code { get; } = code;

    /// <inheritdoc />
    public override IReadOnlyList<AlgorithmKeyType> KeyTypes => StaticKeyTypes;

    private HashAlgorithmName HashAlgorithmName { get; } = hashAlgorithmName;

    internal int KeySizeBytes { get; } = (keySizeBits + 7) >> 3;

    /// <summary>
    /// Gets the number of PBKDF2 iterations written to a header that names no <c>p2c</c>.
    /// </summary>
    internal int DefaultIterationCount { get; } = defaultIterationCount;

    /// <summary>
    /// Gets the largest <c>p2c</c> a header may name, twice <see cref="DefaultIterationCount"/>, as
    /// draft-ietf-oauth-rfc8725bis §3.13 recommends.
    /// </summary>
    // See ADR-1692.
    internal int MaxIterationCount => DefaultIterationCount * 2;

    /// <inheritdoc />
    public override IEnumerable<KeySizes> GetLegalCekByteSizes(int kekSizeBits) =>
        AesKeyWrap.LegalCekByteSizes;

    /// <inheritdoc />
    public override int GetEncryptedContentKeySizeBytes(int kekSizeBits, int cekSizeBytes) =>
        AesKeyWrap.GetEncryptedContentKeySizeBytes(cekSizeBytes);

    /// <inheritdoc />
    public override void WrapKey(
        SecretKey secretKey,
        IDictionary<string, object> header,
        ReadOnlySpan<byte> contentKey,
        IBufferWriter<byte> encryptedContentKeyWriter
    )
    {
        var validatedSecretKey = secretKey.Validate<SymmetricSecretKey>(StaticKeyBitSizes);

        if (!header.TryGetValue<string>(JoseClaimNames.Header.Alg, out var alg))
        {
            throw new JoseException("The JWT header is missing the 'alg' field.");
        }

        // A p2c the caller names but that isn't an integer is refused, never given the default in its place.
        int iterationCount;
        if (!header.ContainsKey(JoseClaimNames.Header.P2c))
        {
            iterationCount = DefaultIterationCount;
        }
        else if (!header.TryGetValue<int>(JoseClaimNames.Header.P2c, out iterationCount))
        {
            throw new JoseException("The 'p2c' field in the JWT header must be an integer.");
        }

        if (iterationCount < MinIterationCount)
        {
            throw new JoseException(
                $"The 'p2c' field in the JWT header must be at least {MinIterationCount}"
            );
        }

        if (iterationCount > MaxIterationCount)
        {
            throw new JoseException(
                $"The 'p2c' field in the JWT header must be at most {MaxIterationCount}"
            );
        }

        ValidateContentKeySize(secretKey.KeySizeBits, contentKey.Length);

        var algByteCount = SecureEncoding.ASCII.GetByteCount(alg);
        var saltByteCount = algByteCount + 1 + SaltInputSizeBytes;

        var salt =
            saltByteCount <= JoseConstants.MaxStackAlloc
                ? stackalloc byte[saltByteCount]
                : GC.AllocateUninitializedArray<byte>(saltByteCount, pinned: false);

        var algBytesWritten = SecureEncoding.ASCII.GetBytes(alg, salt);
        Debug.Assert(algBytesWritten == algByteCount);

        salt[algByteCount] = 0x00;

        var saltInput = salt[(algByteCount + 1)..];
        Debug.Assert(saltInput.Length == SaltInputSizeBytes);

        RandomNumberGenerator.Fill(saltInput);

        header[JoseClaimNames.Header.P2c] = iterationCount;
        header[JoseClaimNames.Header.P2s] = BinaryTextEncoding.EncodeToString(
            saltInput,
            BinaryTextFormat.Base64UrlStrict
        );

        using var privateKeyBuffer = BufferFactory.CreateContiguousBufferWriter(
            isSensitive: true,
            secretKey.KeySizeBytes
        );
        IBufferWriter<byte> privateKeyWriter = privateKeyBuffer;

        validatedSecretKey.ExportPrivateKey(ref privateKeyWriter);
        Debug.Assert(privateKeyBuffer.WrittenCount == validatedSecretKey.KeySizeBytes);

        var privateKeySpan = privateKeyBuffer.WrittenSpan;

        using var newKek = BufferFactory.CreatePinnedArray(KeySizeBytes);

        Rfc2898DeriveBytes.Pbkdf2(privateKeySpan, salt, newKek, iterationCount, HashAlgorithmName);

        AesKeyWrap.WrapKey(newKek, contentKey, ref encryptedContentKeyWriter);
    }

    /// <inheritdoc />
    public override bool TryUnwrapKey(
        SecretKey secretKey,
        JsonElement header,
        ReadOnlySpan<byte> encryptedContentKey,
        Span<byte> contentKey,
        out int bytesWritten
    )
    {
        var validatedSecretKey = secretKey.Validate<SymmetricSecretKey>(StaticKeyBitSizes);

        if (!header.TryGetPropertyValue<string>(JoseClaimNames.Header.Alg, out var alg))
        {
            throw new JoseException("The JWT header is missing the 'alg' field.");
        }

        if (!header.TryGetPropertyValue<int>(JoseClaimNames.Header.P2c, out var iterationCount))
        {
            throw new JoseException("The JWT header is missing the 'p2c' field.");
        }

        if (!header.TryGetPropertyValue<string>(JoseClaimNames.Header.P2s, out var saltInputString))
        {
            throw new JoseException("The JWT header is missing the 'p2s' field.");
        }

        if (iterationCount < MinIterationCount)
        {
            throw new JoseException(
                $"The 'p2c' field in the JWT header must be at least {MinIterationCount}"
            );
        }

        if (iterationCount > MaxIterationCount)
        {
            throw new JoseException(
                $"The 'p2c' field in the JWT header must be at most {MaxIterationCount}"
            );
        }

        // The salt input is base64url without padding (RFC 7515 §2), so its length shows its decoded size without
        // decoding it.
        if (
            saltInputString.Length
            != BinaryTextEncoding.GetEncodedLength(
                SaltInputSizeBytes,
                BinaryTextFormat.Base64UrlStrict
            )
        )
        {
            throw new JoseException(
                "The salt input ('p2s') does not have a valid size for this cryptographic algorithm."
            );
        }

        const int minEncryptedContentKeyByteCount =
            DefaultAesKeyWrap.IntermediateByteCount + DefaultAesKeyWrap.ChunkByteCount;
        if (
            encryptedContentKey.Length < minEncryptedContentKeyByteCount
            || encryptedContentKey.Length % DefaultAesKeyWrap.ChunkByteCount != 0
        )
        {
            throw new JoseException(
                "The encrypted content encryption key (CEK) does not have a valid size for this cryptographic algorithm."
            );
        }

        var minContentKeyByteCount = encryptedContentKey.Length - DefaultAesKeyWrap.ChunkByteCount;
        if (contentKey.Length < minContentKeyByteCount)
        {
            bytesWritten = 0;
            return false;
        }

        var algByteCount = SecureEncoding.ASCII.GetByteCount(alg);
        var saltByteCount = algByteCount + 1 + SaltInputSizeBytes;

        var salt =
            saltByteCount <= JoseConstants.MaxStackAlloc
                ? stackalloc byte[saltByteCount]
                : GC.AllocateUninitializedArray<byte>(saltByteCount, pinned: false);

        var algBytesWritten = SecureEncoding.ASCII.GetBytes(alg, salt);
        Debug.Assert(algBytesWritten == algByteCount);

        salt[algByteCount] = 0x00;

        var saltInput = salt[(algByteCount + 1)..];
        Debug.Assert(saltInput.Length == SaltInputSizeBytes);
        DecodeSaltInput(saltInputString, saltInput);

        using var privateKeyBuffer = BufferFactory.CreateContiguousBufferWriter(
            isSensitive: true,
            secretKey.KeySizeBytes
        );
        IBufferWriter<byte> privateKeyWriter = privateKeyBuffer;

        validatedSecretKey.ExportPrivateKey(ref privateKeyWriter);
        Debug.Assert(privateKeyBuffer.WrittenCount == validatedSecretKey.KeySizeBytes);

        var privateKeySpan = privateKeyBuffer.WrittenSpan;

        using var newKek = BufferFactory.CreatePinnedArray(KeySizeBytes);

        Rfc2898DeriveBytes.Pbkdf2(privateKeySpan, salt, newKek, iterationCount, HashAlgorithmName);

        var contentKeyWriter = contentKey.GetFixedBufferWriter();

        AesKeyWrap.UnwrapKey(newKek, encryptedContentKey, ref contentKeyWriter);

        bytesWritten = contentKeyWriter.WrittenCount;
        return true;
    }

    private static void DecodeSaltInput(string saltInputString, Span<byte> saltInput)
    {
        // The salt input is read from the JWE header, so a value that does not decode to exactly the salt input's size
        // is refused before any key is derived from it.
        bool decoded;
        int bytesWritten;
        try
        {
            decoded = BinaryTextEncoding.TryDecode(
                saltInputString,
                BinaryTextFormat.Base64UrlStrict,
                saltInput,
                out bytesWritten
            );
        }
        catch (FormatException exception)
        {
            throw new JoseException(
                "The salt input ('p2s') in the JWT header is not valid base64url.",
                exception
            );
        }

        if (!decoded || bytesWritten != SaltInputSizeBytes)
        {
            throw new JoseException(
                "The salt input ('p2s') in the JWT header is not valid base64url."
            );
        }
    }
}
