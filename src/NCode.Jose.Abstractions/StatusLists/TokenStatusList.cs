// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.StatusLists;

/// <summary>
/// Represents a Token Status List (draft-ietf-oauth-status-list-21 §4.1): the statuses of referenced tokens, each of
/// 1, 2, 4 or 8 bits, packed into bytes, where the status at index <c>i</c> occupies bits <c>i * Bits</c> up to
/// <c>(i + 1) * Bits</c> from the least significant bit of the first byte (ADR-1650 decision 1).
/// </summary>
[PublicAPI]
public sealed class TokenStatusList
{
    /// <summary>
    /// The default limit, in bytes, of a status list after decompression: 1 MiB, or 8 388 608 statuses of one bit.
    /// </summary>
    public const int DefaultMaxDecompressedSizeBytes = 1_048_576;

    private const int MinimumCapacityBytes = 16;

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
    /// Determines whether a number of bits per status is one that a status list supports.
    /// </summary>
    /// <param name="bits">The number of bits to check.</param>
    /// <returns><see langword="true"/> when <paramref name="bits"/> is 1, 2, 4 or 8.</returns>
    private static bool IsSupportedBits(int bits)
    {
        return bits is 1 or 2 or 4 or 8;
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
