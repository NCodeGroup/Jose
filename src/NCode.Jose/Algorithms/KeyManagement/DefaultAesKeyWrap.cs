// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Jose.Exceptions;

namespace NCode.Jose.Algorithms.KeyManagement;

/// <summary>
/// Provides a default implementation for the <see cref="IAesKeyWrap"/> interface.
/// </summary>
/// <remarks>
/// The variables in the implementation are identical to the following RFC so that code can be easily compared.
/// https://datatracker.ietf.org/doc/html/rfc3394#section-2.2.1
/// </remarks>
internal class DefaultAesKeyWrap : IAesKeyWrap
{
    /// <summary>
    /// Provides a singleton instance for <see cref="DefaultAesKeyWrap"/>.
    /// </summary>
    public static DefaultAesKeyWrap Singleton { get; } = new();

    private const int ChunkBitCount = 64;
    internal const int ChunkByteCount = ChunkBitCount >> 3;

    private const int IntermediateBitCount = ChunkBitCount << 1; // i.e. 128
    internal const int IntermediateByteCount = IntermediateBitCount >> 3;

    /// <summary>
    /// The number of bytes in the input block and the output block of one AES call.
    /// </summary>
    private const int BlockPairByteCount = IntermediateByteCount << 1; // i.e. 32

    /// <summary>
    /// The number of bytes of the working buffer each key wrap rents: the block pair, then the 64-bit A register,
    /// then the 64-bit (A ^ t) that UnwrapKey decrypts, which WrapKey leaves unused.
    /// </summary>
    private const int WorkspaceByteCount = BlockPairByteCount + (ChunkByteCount << 1); // i.e. 48

    private static IReadOnlyCollection<KeySizes> StaticLegalCekByteSizes { get; } =
    [new(minSize: IntermediateByteCount, maxSize: int.MaxValue, skipSize: ChunkByteCount)];

    // 0xA6A6A6A6A6A6A6A6
    // ReSharper disable once InconsistentNaming
    private static ReadOnlySpan<byte> DefaultIV => [0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6];

    /// <inheritdoc />
    public IReadOnlyCollection<KeySizes> LegalCekByteSizes => StaticLegalCekByteSizes;

    /// <inheritdoc />
    public int GetEncryptedContentKeySizeBytes(int contentKeySizeBytes) =>
        GetCipherTextSizeBytes(contentKeySizeBytes, out _);

    internal static int GetCipherTextSizeBytes(int contentKeySizeBytes, out int blocks)
    {
        if (contentKeySizeBytes < IntermediateByteCount)
        {
            throw new JoseException($"The CEK must be at least {IntermediateBitCount} bits.");
        }

        var (quotient, remainder) = Math.DivRem(contentKeySizeBytes, ChunkByteCount);
        if (remainder != 0)
        {
            throw new JoseException($"The CEK must be a multiple of {ChunkBitCount} bits.");
        }

        blocks = quotient;
        return contentKeySizeBytes + ChunkByteCount;
    }

    /// <inheritdoc />
    public void WrapKey<TWriter>(
        ReadOnlySpan<byte> keyEncryptionKey,
        ReadOnlySpan<byte> contentKey,
        ref TWriter encryptedContentKeyWriter
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        /*
           Inputs:  Plaintext, n 64-bit values {P1, P2, ..., Pn}, and
                    Key, K (the KEK).
           Outputs: Ciphertext, (n+1) 64-bit values {C0, C1, ..., Cn}.
        */

        var encryptedContentKeySizeBytes = GetCipherTextSizeBytes(contentKey.Length, out var n);

        using var aes = Aes.Create();
        aes.SetKey(keyEncryptionKey);

        /*
           1) Initialize variables.

               Set A = IV, an initial value (see 2.2.3)
               For i = 1 to n
                   R[i] = P[i]
        */

        using var blockLease = BufferFactory.Rent(
            WorkspaceByteCount,
            isSensitive: true,
            out Span<byte> blocks
        );
        var encryptBuffer = blocks[..IntermediateByteCount];
        var b = blocks[IntermediateByteCount..BlockPairByteCount];
        var a = blocks.Slice(BlockPairByteCount, ChunkByteCount);
        DefaultIV.CopyTo(a);

        using var keyLease = BufferFactory.Rent(
            contentKey.Length,
            isSensitive: true,
            out Span<byte> r
        );
        contentKey.CopyTo(r);

        /*
           2) Calculate intermediate values.

               For j = 0 to 5
                   For i=1 to n
                       B = AES(K, A | R[i])
                       A = MSB(64, B) ^ t where t = (n*j)+i
                       R[i] = LSB(64, B)
        */

        for (var j = 0; j < 6; ++j)
        {
            for (var i = 0; i < n; ++i)
            {
                var t = n * j + i + 1u; // coerce as Int64
                var ri = r.Slice(i * ChunkByteCount, ChunkByteCount);

                Concat(a, ri, encryptBuffer);
                // AES(K, A | R[i]) is AES on one 128-bit block (RFC 3394 §2.2.1), which is what ECB over exactly one
                // block computes: no message is encrypted in ECB mode here.
                aes.EncryptEcb(encryptBuffer, b, PaddingMode.None);

                b[..ChunkByteCount].CopyTo(a);
                Xor(a, t, a);

                b[ChunkByteCount..].CopyTo(ri);
            }
        }

        /*
           3) Output the results.

               Set C[0] = A
               For i = 1 to n
                   C[i] = R[i]
        */

        var encryptedContentKey = encryptedContentKeyWriter.GetSpan(encryptedContentKeySizeBytes);
        Concat(a, r, encryptedContentKey);
        encryptedContentKeyWriter.Advance(encryptedContentKeySizeBytes);
    }

    /// <inheritdoc />
    public int GetContentKeySizeBytes(int encryptedContentKeySizeBytes) =>
        GetUnwrapKeySizeBytes(encryptedContentKeySizeBytes, out _);

    internal static int GetUnwrapKeySizeBytes(int encryptedContentKeySizeBytes, out int blocks)
    {
        if (encryptedContentKeySizeBytes < IntermediateByteCount)
        {
            throw new JoseException($"Encrypted KEK must be at least {IntermediateBitCount} bits.");
        }

        var (quotient, remainder) = Math.DivRem(encryptedContentKeySizeBytes, ChunkByteCount);
        if (remainder != 0)
        {
            throw new JoseException($"Encrypted KEK must be a multiple of {ChunkBitCount} bits.");
        }

        blocks = quotient - 1;
        return encryptedContentKeySizeBytes - ChunkByteCount;
    }

    /// <inheritdoc />
    public void UnwrapKey<TWriter>(
        ReadOnlySpan<byte> keyEncryptionKey,
        ReadOnlySpan<byte> encryptedContentKey,
        ref TWriter contentKeyWriter
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        /*
           Inputs:  Ciphertext, (n+1) 64-bit values {C0, C1, ..., Cn}, and
                    Key, K (the KEK).
           Outputs: Plaintext, n 64-bit values {P0, P1, K, Pn}.
        */

        var contentKeySizeBytes = GetUnwrapKeySizeBytes(encryptedContentKey.Length, out var n);

        using var aes = Aes.Create();
        aes.SetKey(keyEncryptionKey);

        /*
           1) Initialize variables.

               Set A = C[0]
               For i = 1 to n
                   R[i] = C[i]
        */

        using var keyLease = BufferFactory.Rent(
            contentKeySizeBytes,
            isSensitive: true,
            out Span<byte> r
        );
        encryptedContentKey[ChunkByteCount..].CopyTo(r);

        using var blockLease = BufferFactory.Rent(
            WorkspaceByteCount,
            isSensitive: true,
            out Span<byte> blocks
        );
        var decryptBuffer = blocks[..IntermediateByteCount];
        var b = blocks[IntermediateByteCount..BlockPairByteCount];
        var a = blocks.Slice(BlockPairByteCount, ChunkByteCount);
        var xorBuffer = blocks.Slice(BlockPairByteCount + ChunkByteCount, ChunkByteCount);
        encryptedContentKey[..ChunkByteCount].CopyTo(a);

        /*
           2) Compute intermediate values.

               For j = 5 to 0
                   For i = n to 1
                       B = AES-1(K, (A ^ t) | R[i]) where t = n*j+i
                       A = MSB(64, B)
                       R[i] = LSB(64, B)
        */

        for (var j = 5; j >= 0; --j)
        {
            for (var i = n - 1; i >= 0; --i)
            {
                var t = n * j + i + 1u; // coerce as Int64
                var ri = r.Slice(i * ChunkByteCount, ChunkByteCount);

                Xor(a, t, xorBuffer);
                Concat(xorBuffer, ri, decryptBuffer);
                // AES-1(K, (A ^ t) | R[i]) is AES on one 128-bit block (RFC 3394 §2.2.2), which is what ECB over
                // exactly one block computes: no message is decrypted in ECB mode here.
                aes.DecryptEcb(decryptBuffer, b, PaddingMode.None);

                b[..ChunkByteCount].CopyTo(a);
                b[ChunkByteCount..].CopyTo(ri);
            }
        }

        /*
           3) Output results.

           If A is an appropriate initial value (see 2.2.3),
           Then
               For i = 1 to n
                   P[i] = R[i]
           Else
               Return an error
        */

        if (!CryptographicOperations.FixedTimeEquals(a, DefaultIV))
            throw new JoseEncryptionException(
                "Failed to decrypt the encrypted content encryption key (CEK). DefaultIV doesn't match."
            );

        var contentKeySpan = contentKeyWriter.GetSpan(contentKeySizeBytes);
        r.CopyTo(contentKeySpan);
        contentKeyWriter.Advance(contentKeySizeBytes);
    }

    private static void Xor(ReadOnlySpan<byte> xBuffer, long y, Span<byte> destination)
    {
        if (xBuffer.Length < sizeof(long) || destination.Length < sizeof(long))
            throw new InvalidOperationException();

        var x = BinaryPrimitives.ReadInt64BigEndian(xBuffer);

        var result = x ^ y;

        BinaryPrimitives.WriteInt64BigEndian(destination, result);
    }

    private static void Concat(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> destination)
    {
        if (a.Length + b.Length > destination.Length)
            throw new InvalidOperationException();

        a.CopyTo(destination);
        b.CopyTo(destination[a.Length..]);
    }
}
