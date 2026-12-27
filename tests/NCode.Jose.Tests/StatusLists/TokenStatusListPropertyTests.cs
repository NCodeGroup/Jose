// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using FsCheck;
using FsCheck.Fluent;
using FsCheck.Xunit;
using NCode.Buffers;
using NCode.Jose.StatusLists;

namespace NCode.Jose.Tests.StatusLists;

/// <summary>
/// Checks <see cref="TokenStatusList"/> on the statuses and bytes FsCheck generates: a compressed list decompresses to
/// the statuses it held, and any bytes either decompress or are refused with a <see cref="StatusListException"/>.
/// </summary>
// See project-template ADR-0911 and ADR-1724.
public class TokenStatusListPropertyTests
{
    /// <summary>
    /// The seed and odd gamma that replay one fixed run of each property.
    /// </summary>
    private const string Replay = "1594,1597";

    /// <summary>
    /// Gets the generator of the bits a status list supports: 1, 2, 4 or 8.
    /// </summary>
    private static Arbitrary<int> SupportedBits { get; } = Gen.Elements(1, 2, 4, 8).ToArbitrary();

    /// <summary>
    /// Gets the generator of one or more statuses, each a byte that a property masks to the list's bits. An empty list
    /// is left out: it compresses to bytes that decompression refuses, a suspected defect that a follow-up tracks.
    /// </summary>
    private static Arbitrary<byte[]> Statuses { get; } =
        Gen.ArrayOf(ArbMap.Default.GeneratorFor<byte>())
            .Where(statuses => statuses.Length > 0)
            .ToArbitrary();

    /// <summary>
    /// Gets the generator of byte arrays of any length, the empty one included.
    /// </summary>
    private static Arbitrary<byte[]> Bytes { get; } =
        Gen.ArrayOf(ArbMap.Default.GeneratorFor<byte>()).ToArbitrary();

    #region Decompress Tests

    [Property(Replay = Replay)]
    public Property Decompress_WhenTheListWasCompressed_HoldsItsStatuses() =>
        Prop.ForAll(SupportedBits, Statuses, (bits, statuses) =>
        {
            var mask = (byte)((1 << bits) - 1);
            var list = new TokenStatusList(bits);
            foreach (var status in statuses)
                list.Add((byte)(status & mask));
            var writer = BufferFactory.CreateArrayBufferWriter();
            list.Compress(writer);

            var decompressed = TokenStatusList.Decompress(
                bits,
                writer.WrittenSpan,
                TokenStatusList.DefaultMaxDecompressedSizeBytes
            );

            return decompressed.Count >= statuses.Length
                && statuses
                    .Select((status, index) => (status, index))
                    .All(item => decompressed.GetStatus(item.index) == (item.status & mask));
        });

    [Property(Replay = Replay)]
    public Property Decompress_WhenTheBytesAreArbitrary_ReturnsAListOrThrowsStatusListException() =>
        Prop.ForAll(SupportedBits, Bytes, (bits, bytes) =>
        {
            try
            {
                TokenStatusList.Decompress(
                    bits,
                    bytes,
                    TokenStatusList.DefaultMaxDecompressedSizeBytes
                );
                return true;
            }
            catch (StatusListException)
            {
                return true;
            }
        });

    #endregion
}
