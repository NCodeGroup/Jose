// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.IO.Compression;
using NCode.Buffers;
using Nerdbank.Streams;

namespace NCode.Jose.Algorithms.Compression;

/// <summary>
/// Provides an implementation of <see cref="CompressionAlgorithm"/> that uses the <c>DEFLATE (RFC1951)</c> algorithm
/// for compression.
/// </summary>
internal class DeflateCompressionAlgorithm : CompressionAlgorithm
{
    /// <summary>
    /// Gets a singleton instance of <see cref="DeflateCompressionAlgorithm"/>.
    /// </summary>
    public static DeflateCompressionAlgorithm Singleton { get; } = new();

    /// <inheritdoc />
    public override string Code => AlgorithmCodes.Compression.Deflate;

    /// <summary>
    /// Initializes a new instance of the <see cref="DeflateCompressionAlgorithm"/> class.
    /// </summary>
    private DeflateCompressionAlgorithm()
    {
        // nothing
    }

    /// <inheritdoc />
    public override void Compress(
        ReadOnlySpan<byte> uncompressedData,
        IBufferWriter<byte> compressedData
    )
    {
        if (uncompressedData.IsEmpty)
            return;

        using var compressedStream = compressedData.AsStream();
        using var deflateStream = new DeflateStream(compressedStream, CompressionLevel.Optimal);

        deflateStream.Write(uncompressedData);
    }

    /// <inheritdoc />
    public override void Decompress(
        ReadOnlySpan<byte> compressedData,
        IBufferWriter<byte> uncompressedData
    )
    {
        if (compressedData.IsEmpty)
            return;

        // The compressed data is decrypted JWE plaintext, so its copy is rented as sensitive: pinned, and zeroed
        // when the stream is disposed (ADR-1567 decisions 3 and 9).
        using var compressedStream = BufferFactory.CreatePooledStream(
            isSensitive: true,
            initialCapacity: compressedData.Length
        );
        compressedStream.Write(compressedData);
        compressedStream.Position = 0;

        using var deflateStream = new DeflateStream(compressedStream, CompressionMode.Decompress);

        int bytesRead;
        do
        {
            var buffer = uncompressedData.GetSpan();
            bytesRead = deflateStream.Read(buffer);
            uncompressedData.Advance(bytesRead);
        } while (bytesRead > 0);
    }
}
