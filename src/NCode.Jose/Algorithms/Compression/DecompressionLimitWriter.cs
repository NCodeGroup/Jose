// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using NCode.Jose.Exceptions;

namespace NCode.Jose.Algorithms.Compression;

/// <summary>
/// Passes decompressed bytes on to another <see cref="IBufferWriter{T}"/> and throws a
/// <see cref="JoseDecompressionException"/> once they would pass a limit, so a decompression bomb stops at the limit
/// instead of filling memory.
/// </summary>
/// <param name="inner">The writer that receives the decompressed bytes.</param>
/// <param name="maxSizeBytes">The largest number of bytes that the writer passes on.</param>
// See ADR-1611.
internal class DecompressionLimitWriter(IBufferWriter<byte> inner, int maxSizeBytes)
    : IBufferWriter<byte>
{
    /// <summary>
    /// Gets the writer that receives the decompressed bytes.
    /// </summary>
    private IBufferWriter<byte> Inner { get; } = inner;

    /// <summary>
    /// Gets the largest number of bytes that the writer passes on.
    /// </summary>
    private int MaxSizeBytes { get; } = maxSizeBytes;

    /// <summary>
    /// Gets or sets the number of bytes that the writer has passed on.
    /// </summary>
    private int BytesWritten { get; set; }

    /// <inheritdoc />
    public void Advance(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);

        var remaining = MaxSizeBytes - BytesWritten;
        if (count > remaining)
            throw new JoseDecompressionException(
                $"The decompressed JWE payload is larger than {MaxSizeBytes} bytes, the limit that JoseSerializerOptions.MaxDecompressedSizeBytes sets."
            );

        Inner.Advance(count);
        BytesWritten += count;
    }

    /// <inheritdoc />
    public Memory<byte> GetMemory(int sizeHint = 0) => Inner.GetMemory(sizeHint);

    /// <inheritdoc />
    public Span<byte> GetSpan(int sizeHint = 0) => Inner.GetSpan(sizeHint);
}
