// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using Jose;
using NCode.Jose.Algorithms.Compression;
using Nerdbank.Streams;

namespace NCode.Jose.Tests.Algorithms.Compression;

public class DeflateCompressionAlgorithmTests : BaseTests
{
    private Mock<IBufferWriter<byte>> MockBufferWriter { get; }
    private static DeflateCompressionAlgorithm Algorithm => DeflateCompressionAlgorithm.Singleton;
    private DeflateCompression ControlAlgorithm { get; } = new(256000L);

    public DeflateCompressionAlgorithmTests()
    {
        MockBufferWriter = CreateStrictMock<IBufferWriter<byte>>();
    }

    [Fact]
    public void Code_ReturnsDefCode()
    {
        var result = Algorithm.Code;
        Assert.Equal("DEF", result);
    }

    [Fact]
    public void Compress_GivenEmpty_ThenValid()
    {
        Algorithm.Compress(Span<byte>.Empty, MockBufferWriter.Object);
    }

    [Fact]
    public void Compress_WhenGivenData_ReturnsCompressed()
    {
        Span<byte> uncompressedData = new byte[4096];
        RandomNumberGenerator.Fill(uncompressedData);

        var expected = ControlAlgorithm.Compress(uncompressedData.ToArray());

        using var compressedData = new Sequence<byte>(ArrayPool<byte>.Shared);

        Algorithm.Compress(uncompressedData, compressedData);

        Assert.Equal(expected, compressedData.AsReadOnlySequence.ToArray());
    }

    [Fact]
    public void Decompress_GivenEmpty_ThenValid()
    {
        Algorithm.Decompress(Span<byte>.Empty, MockBufferWriter.Object);
    }

    [Fact]
    public void Decompress_WhenGivenData_ReturnsDecompressed()
    {
        Span<byte> uncompressedData1 = new byte[4096];
        RandomNumberGenerator.Fill(uncompressedData1);
        var compressedData = ControlAlgorithm.Compress(uncompressedData1.ToArray());

        var expected = ControlAlgorithm.Decompress(compressedData.ToArray());

        using var uncompressedData2 = new Sequence<byte>(ArrayPool<byte>.Shared);

        Algorithm.Decompress(compressedData, uncompressedData2);

        Assert.Equal(expected, uncompressedData2.AsReadOnlySequence.ToArray());
    }

    [Fact]
    public void Decompress_WhenGivenSliceOfLargerBuffer_ReturnsDecompressed()
    {
        const int offset = 32;
        var uncompressedData1 = new byte[4096];
        RandomNumberGenerator.Fill(uncompressedData1);
        var compressedData = ControlAlgorithm.Compress(uncompressedData1);

        var buffer = new byte[compressedData.Length + 2 * offset];
        buffer.AsSpan().Fill(0xFF);
        compressedData.CopyTo(buffer, offset);

        using var uncompressedData2 = new Sequence<byte>(ArrayPool<byte>.Shared);

        Algorithm.Decompress(buffer.AsSpan(offset, compressedData.Length), uncompressedData2);

        Assert.Equal(uncompressedData1, uncompressedData2.AsReadOnlySequence.ToArray());
    }

    [Fact]
    public void Decompress_WhenOutputIsLargerThanInput_ReturnsDecompressed()
    {
        var uncompressedData1 = new byte[1024 * 1024];
        uncompressedData1.AsSpan().Fill(0x41);
        var compressedData = ControlAlgorithm.Compress(uncompressedData1);
        Assert.True(compressedData.Length < uncompressedData1.Length / 100);

        using var uncompressedData2 = new Sequence<byte>(ArrayPool<byte>.Shared);

        Algorithm.Decompress(compressedData, uncompressedData2);

        Assert.Equal(uncompressedData1, uncompressedData2.AsReadOnlySequence.ToArray());
    }

    [Fact]
    public void Decompress_WhenBlockTypeIsReserved_ThrowsInvalidDataException()
    {
        // 0x07 sets BFINAL and the reserved block type 11 (RFC 1951 section 3.2.3), which every inflater refuses.
        byte[] compressedData = [0x07];
        using var uncompressedData = new Sequence<byte>(ArrayPool<byte>.Shared);

        Assert.Throws<InvalidDataException>(() =>
            Algorithm.Decompress(compressedData, uncompressedData)
        );
    }
}
