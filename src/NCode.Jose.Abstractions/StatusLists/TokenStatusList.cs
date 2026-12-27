// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.IO.Compression;
using JetBrains.Annotations;
using NCode.Buffers;

namespace NCode.Jose.StatusLists;

/// <summary>
/// Represents a Token Status List (draft-ietf-oauth-status-list-21 §4.1): the statuses of referenced tokens, each of
/// 1, 2, 4 or 8 bits, packed into bytes, where the status at index <c>i</c> occupies bits <c>i * Bits</c> up to
/// <c>(i + 1) * Bits</c> from the least significant bit of the first byte.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1650 decision 1.
[PublicAPI]
[Experimental("NCJEXP0002")]
public sealed class TokenStatusList
{
    /// <summary>
    /// The default limit, in bytes, of a status list after decompression: 1 MiB, or 8 388 608 statuses of one bit.
    /// </summary>
    public const int DefaultMaxDecompressedSizeBytes = 1_048_576;

    /// <summary>
    /// The smallest capacity, in bytes, that the list grows to when it needs more room.
    /// </summary>
    private const int MinimumCapacityBytes = 16;

    /// <summary>
    /// Gets the zlib stream (RFC 1950) of no data: the header of the smallest size, an empty final fixed-Huffman
    /// block (RFC 1951) and the Adler-32 of no data, 1. <c>ZLibStream</c> writes no byte at all when no byte was
    /// written to it, so <see cref="Compress"/> writes this stream for a list of no status.
    /// </summary>
    private static ReadOnlySpan<byte> EmptyZlibStream =>
        [0x78, 0xDA, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];

    /// <summary>
    /// Determines whether a number of bits per status is one that a status list supports: 1, 2, 4 or 8.
    /// </summary>
    /// <param name="bits">The number of bits to check.</param>
    /// <returns><see langword="true"/> when <paramref name="bits"/> is 1, 2, 4 or 8; otherwise,
    /// <see langword="false"/>.</returns>
    // See ADR-1650 decision 1.
    public static bool IsSupportedBits(int bits)
    {
        return bits is 1 or 2 or 4 or 8;
    }

    /// <summary>
    /// Decompresses a status list from a zlib stream (RFC 1950) and holds it to a limit.
    /// It never keeps a byte past the limit, and it checks the stream's Adler-32 against the input's last 4 bytes, which
    /// refuses a truncated stream and trailing bytes that the zlib reader accepts.
    /// </summary>
    /// <param name="bits">The number of bits of each status: 1, 2, 4 or 8.</param>
    /// <param name="compressed">The compressed bytes of the list.</param>
    /// <param name="maxDecompressedSizeBytes">The most bytes the list may hold after decompression; at least 1.</param>
    /// <returns>The status list, which holds <c>bytes * 8 / bits</c> statuses.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxDecompressedSizeBytes"/> is less than 1.
    /// </exception>
    /// <exception cref="StatusListException">The list is not a valid status list: its
    /// <see cref="StatusListException.FailureCode"/> is <see cref="StatusListFailureCodes.InvalidStatusList"/> when
    /// <paramref name="bits"/> is not 1, 2, 4 or 8 or the stream is malformed, and
    /// <see cref="StatusListFailureCodes.StatusListTooLarge"/> when it holds more bytes than
    /// <paramref name="maxDecompressedSizeBytes"/>.</exception>
    // See ADR-1650 decisions 2 and 3.
    public static TokenStatusList Decompress(
        int bits,
        ReadOnlySpan<byte> compressed,
        int maxDecompressedSizeBytes
    )
    {
        if (maxDecompressedSizeBytes < 1)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxDecompressedSizeBytes),
                maxDecompressedSizeBytes,
                "The limit of the decompressed size must be at least 1."
            );
        }

        if (!IsSupportedBits(bits))
        {
            throw new StatusListException("The bits of a status must be 1, 2, 4 or 8.")
            {
                FailureCode = StatusListFailureCodes.InvalidStatusList,
            };
        }

        // A zlib stream is at least a 2-byte header, 1 byte of DEFLATE data and a 4-byte Adler-32.
        const int adler32Length = 4;
        const int minimumCompressedLength = 2 + 1 + adler32Length;
        const int chunkSize = 8192;
        if (compressed.Length < minimumCompressedLength)
        {
            throw new StatusListException("The compressed status list is too short.")
            {
                FailureCode = StatusListFailureCodes.InvalidStatusList,
            };
        }

        // The input and the output are rented: only the list's own bytes are allocated, once, at their exact size.
        using var input = BufferFactory.CreatePooledStream(
            isSensitive: false,
            initialCapacity: compressed.Length
        );
        input.Write(compressed);
        input.Position = 0;

        using var zlib = new ZLibStream(input, CompressionMode.Decompress);
        using var output = BufferFactory.CreateContiguousBufferWriter(
            isSensitive: false,
            initialCapacity: chunkSize
        );

        try
        {
            while (true)
            {
                var chunk = output.GetSpan(chunkSize)[..chunkSize];
                var read = zlib.Read(chunk);
                if (read == 0)
                {
                    break;
                }

                if (read > maxDecompressedSizeBytes - output.WrittenCount)
                {
                    throw new StatusListException(
                        "The status list is larger than the limit allows."
                    )
                    {
                        FailureCode = StatusListFailureCodes.StatusListTooLarge,
                    };
                }

                output.Advance(read);
            }
        }
        // The zlib reader throws an IOException, not an InvalidDataException, for a stream it can't read at all,
        // such as one whose header asks for a preset dictionary (RFC 1950 FDICT), which a status list never has;
        // the input is in memory, so no other IOException reaches here.
        catch (Exception exception) when (exception is InvalidDataException or IOException)
        {
            throw new StatusListException(
                "The compressed status list is not a valid zlib stream.",
                exception
            )
            {
                FailureCode = StatusListFailureCodes.InvalidStatusList,
            };
        }

        // ZLibStream accepts a truncated stream and trailing bytes, so the checksum is recomputed over the output and
        // compared with the input's last 4 bytes, which refuses both.
        var checksumBytes = compressed[^adler32Length..];
        var expectedChecksum = BinaryPrimitives.ReadUInt32BigEndian(checksumBytes);
        var inflated = output.WrittenSpan;
        var actualChecksum = ComputeAdler32(inflated);
        if (actualChecksum != expectedChecksum)
        {
            throw new StatusListException(
                "The compressed status list is truncated or has trailing bytes: its checksum does not match."
            )
            {
                FailureCode = StatusListFailureCodes.InvalidStatusList,
            };
        }

        var bytes = inflated.ToArray();
        return new TokenStatusList(bits, bytes);
    }

    /// <summary>
    /// Computes the Adler-32 checksum of RFC 1950 §8.2.
    /// </summary>
    /// <param name="data">The bytes to checksum.</param>
    /// <returns>The checksum: <c>(b &lt;&lt; 16) | a</c>.</returns>
    private static uint ComputeAdler32(ReadOnlySpan<byte> data)
    {
        const uint modulus = 65521;

        // The most bytes summed before b can overflow 32 bits, zlib's NMAX: the modulo runs once per block.
        const int maxBlockLength = 5552;
        uint a = 1;
        uint b = 0;
        var remaining = data;
        while (!remaining.IsEmpty)
        {
            var blockLength = Math.Min(remaining.Length, maxBlockLength);
            foreach (var value in remaining[..blockLength])
            {
                a += value;
                b += a;
            }

            a %= modulus;
            b %= modulus;
            remaining = remaining[blockLength..];
        }

        return (b << 16) | a;
    }

    /// <summary>
    /// Gets the number of bytes that hold a number of statuses.
    /// </summary>
    /// <param name="count">The number of statuses.</param>
    /// <param name="bits">The number of bits of each status.</param>
    /// <returns>The byte count: <c>ceil(count * bits / 8)</c>.</returns>
    private static int GetByteCount(long count, int bits)
    {
        return (int)((count * bits + 7) / 8);
    }

    /// <summary>
    /// Gets the mask of the bits of one status.
    /// </summary>
    /// <param name="bits">The number of bits of each status.</param>
    /// <returns>The mask: <c>(1 &lt;&lt; bits) - 1</c>.</returns>
    private static int GetMask(int bits)
    {
        return (1 << bits) - 1;
    }

    /// <summary>
    /// Gets or sets the bytes of the list, which may hold more room than <see cref="Count"/> statuses need.
    /// </summary>
    private byte[] Bytes { get; set; }

    /// <summary>
    /// Initializes a new instance of the <see cref="TokenStatusList"/> class with no statuses.
    /// </summary>
    /// <param name="bits">The number of bits of each status: 1, 2, 4 or 8.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="bits"/> is not 1, 2, 4 or 8.</exception>
    public TokenStatusList(int bits)
        : this(bits, 0L)
    {
        // nothing
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="TokenStatusList"/> class with <paramref name="count"/> statuses,
    /// all <see cref="TokenStatuses.Valid"/>.
    /// </summary>
    /// <param name="bits">The number of bits of each status: 1, 2, 4 or 8.</param>
    /// <param name="count">The number of statuses.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="bits"/> is not 1, 2, 4 or 8, or
    /// <paramref name="count"/> is negative or needs more bytes than an array can hold.</exception>
    public TokenStatusList(int bits, long count)
    {
        if (!IsSupportedBits(bits))
        {
            throw new ArgumentOutOfRangeException(
                nameof(bits),
                bits,
                "The bits of a status must be 1, 2, 4 or 8."
            );
        }

        if (count < 0 || count > (long)Array.MaxLength * 8 / bits)
        {
            throw new ArgumentOutOfRangeException(
                nameof(count),
                count,
                "The count of statuses must not be negative or need more bytes than an array can hold."
            );
        }

        Bits = bits;
        Count = count;
        Bytes = new byte[GetByteCount(count, bits)];
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="TokenStatusList"/> class over the bytes of a decompressed list.
    /// </summary>
    /// <param name="bits">The number of bits of each status: 1, 2, 4 or 8, which the caller has checked.</param>
    /// <param name="bytes">The decompressed bytes, which the list takes as its own.</param>
    private TokenStatusList(int bits, byte[] bytes)
    {
        Bits = bits;
        Count = (long)bytes.Length * 8 / bits;
        Bytes = bytes;
    }

    /// <summary>
    /// Gets the number of bits of each status: 1, 2, 4 or 8.
    /// </summary>
    public int Bits { get; }

    /// <summary>
    /// Gets the number of statuses in the list.
    /// </summary>
    public long Count { get; private set; }

    /// <summary>
    /// Appends a status to the list.
    /// </summary>
    /// <param name="status">The status to append.</param>
    /// <returns>The index of the appended status, which is <see cref="Count"/> before the call.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="status"/> needs more bits than
    /// <see cref="Bits"/>.</exception>
    /// <exception cref="InvalidOperationException">The list holds as many bytes as an array can.</exception>
    public long Add(byte status)
    {
        ValidateStatus(status);

        var index = Count;
        var requiredBytes = GetByteCount(index + 1, Bits);
        if (requiredBytes > Bytes.Length)
        {
            if (requiredBytes > Array.MaxLength)
            {
                throw new InvalidOperationException(
                    "The status list holds as many bytes as an array can."
                );
            }

            var grownBytes = (int)Math.Min((long)Bytes.Length * 2, Array.MaxLength);
            var capacityBytes = Math.Max(grownBytes, MinimumCapacityBytes);
            var newLength = Math.Max(capacityBytes, requiredBytes);
            var newBytes = new byte[newLength];
            Buffer.BlockCopy(Bytes, 0, newBytes, 0, Bytes.Length);
            Bytes = newBytes;
        }

        Count = index + 1;
        Write(index, status);
        return index;
    }

    /// <summary>
    /// Sets the status at an index.
    /// </summary>
    /// <param name="index">The index of the status, from 0 up to but not including <see cref="Count"/>.</param>
    /// <param name="status">The status to set.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="index"/> is outside the list, or
    /// <paramref name="status"/> needs more bits than <see cref="Bits"/>.</exception>
    public void SetStatus(long index, byte status)
    {
        if (index < 0 || index >= Count)
        {
            throw new ArgumentOutOfRangeException(
                nameof(index),
                index,
                "The index is outside the status list."
            );
        }

        ValidateStatus(status);
        Write(index, status);
    }

    /// <summary>
    /// Gets the status at an index.
    /// </summary>
    /// <param name="index">The index of the status, from 0 up to but not including <see cref="Count"/>.</param>
    /// <returns>The status at <paramref name="index"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="index"/> is negative.</exception>
    /// <exception cref="StatusListException"><paramref name="index"/> is not less than <see cref="Count"/>; its
    /// <see cref="StatusListException.FailureCode"/> is <see cref="StatusListFailureCodes.StatusIndexOutOfRange"/>.
    /// </exception>
    public byte GetStatus(long index)
    {
        if (index < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(index),
                index,
                "The index must not be negative."
            );
        }

        if (index >= Count)
        {
            throw new StatusListException("The index is past the end of the status list.")
            {
                FailureCode = StatusListFailureCodes.StatusIndexOutOfRange,
            };
        }

        var offset = index * Bits;
        var byteIndex = (int)(offset / 8);
        var shift = (int)(offset % 8);
        var mask = GetMask(Bits);
        return (byte)((Bytes[byteIndex] >> shift) & mask);
    }

    /// <summary>
    /// Compresses the list as a zlib stream (RFC 1950) of DEFLATE (RFC 1951) at the smallest size, the form of the
    /// <c>lst</c> member of draft-ietf-oauth-status-list-21 §4.1, and appends it to <paramref name="destination"/>.
    /// The stream holds the first <c>ceil(Count * Bits / 8)</c> bytes of the list, and for a list of no status it is
    /// the complete zlib stream of no data, which <see cref="Decompress"/> reads as a list of no status.
    /// </summary>
    /// <param name="destination">The writer that receives the compressed bytes.</param>
    /// <exception cref="ArgumentNullException"><paramref name="destination"/> is <see langword="null"/>.</exception>
    // See ADR-1650 decision 2.
    public void Compress(IBufferWriter<byte> destination)
    {
        ArgumentNullException.ThrowIfNull(destination);

        var byteCount = GetByteCount(Count, Bits);
        if (byteCount == 0)
        {
            destination.Write(EmptyZlibStream);
            return;
        }

        // A status list holds no secret, so its scratch stream isn't sensitive.
        using var output = BufferFactory.CreatePooledStream(isSensitive: false);
        using (var zlib = new ZLibStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            zlib.Write(Bytes, 0, byteCount);
        }

        destination.Write(output.WrittenSpan);
    }

    /// <summary>
    /// Throws when a status needs more bits than the list holds for each.
    /// </summary>
    /// <param name="status">The status to check.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="status"/> is above <c>(1 &lt;&lt; Bits) - 1</c>.
    /// </exception>
    private void ValidateStatus(byte status)
    {
        if (status > GetMask(Bits))
        {
            throw new ArgumentOutOfRangeException(
                nameof(status),
                status,
                "The status needs more bits than the status list holds for each."
            );
        }
    }

    /// <summary>
    /// Writes a status at an index that is inside the list, leaving its neighbors as they are.
    /// </summary>
    /// <param name="index">The index of the status, inside the list.</param>
    /// <param name="status">The status, which fits in <see cref="Bits"/>.</param>
    private void Write(long index, byte status)
    {
        var offset = index * Bits;
        var byteIndex = (int)(offset / 8);
        var shift = (int)(offset % 8);
        var mask = GetMask(Bits);
        Bytes[byteIndex] = (byte)((Bytes[byteIndex] & ~(mask << shift)) | (status << shift));
    }
}
