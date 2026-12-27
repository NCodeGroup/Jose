// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using NCode.Buffers;
using NCode.Jose.StatusLists;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>status-list</c> target: a Token Status List, its first byte the bits of a status and the rest its
/// zlib stream, decompressed under the default limit and read.
/// </summary>
// See ADR-1692 decision 3 and ADR-1724: a status list that fails throws a StatusListException.
internal static class StatusListTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "status-list";

    /// <summary>
    /// Decompresses the input as a status list and reads its first and last statuses.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (input.IsEmpty)
            return;

        // The low 4 bits give 0 to 15, so the bits a status list refuses are reached as well.
        var bits = input[0] & 0x0F;
        var compressed = input[1..].ToArray();
        FuzzServices.Attempt(
            Name,
            () =>
            {
                var list = TokenStatusList.Decompress(
                    bits,
                    compressed,
                    TokenStatusList.DefaultMaxDecompressedSizeBytes
                );
                if (list.Count > 0)
                {
                    list.GetStatus(0);
                    list.GetStatus(list.Count - 1);
                }
            },
            static exception => exception is StatusListException
        );
    }

    /// <summary>
    /// Writes the seeds: a status list of each supported number of bits, its first byte the bits.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that is already complete.</returns>
    public static ValueTask WriteSeedsAsync(SeedWriter seeds, CancellationToken cancellationToken)
    {
        int[] supportedBits = [1, 2, 4, 8];
        foreach (var bits in supportedBits)
        {
            var list = new TokenStatusList(bits);
            for (var index = 0; index < 64; index++)
                list.Add((byte)(index % (1 << bits)));

            var writer = BufferFactory.CreateArrayBufferWriter();
            writer.Write([(byte)bits]);
            list.Compress(writer);
            seeds.Write($"bits-{bits}", writer.WrittenSpan);
        }

        return ValueTask.CompletedTask;
    }
}
