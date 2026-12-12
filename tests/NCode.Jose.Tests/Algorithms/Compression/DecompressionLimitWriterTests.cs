// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using NCode.Jose.Algorithms.Compression;
using NCode.Jose.Exceptions;

namespace NCode.Jose.Tests.Algorithms.Compression;

public class DecompressionLimitWriterTests
{
    private const int MaxSizeBytes = 4;

    #region Advance Tests

    [Fact]
    public void Advance_WhenBytesReachTheLimit_PassesThemOn()
    {
        var inner = new ArrayBufferWriter<byte>();
        var writer = new DecompressionLimitWriter(inner, MaxSizeBytes);

        writer.GetSpan(MaxSizeBytes);
        writer.Advance(MaxSizeBytes);

        Assert.Equal(MaxSizeBytes, inner.WrittenCount);
    }

    [Fact]
    public void Advance_WhenBytesPassTheLimit_ThrowsJoseDecompressionException()
    {
        var inner = new ArrayBufferWriter<byte>();
        var writer = new DecompressionLimitWriter(inner, MaxSizeBytes);

        writer.GetSpan(MaxSizeBytes + 1);
        var exception = Assert.Throws<JoseDecompressionException>(() =>
            writer.Advance(MaxSizeBytes + 1)
        );

        Assert.Equal(
            "The decompressed JWE payload is larger than 4 bytes, the limit that JoseSerializerOptions.MaxDecompressedSizeBytes sets.",
            exception.Message
        );
        Assert.Equal(0, inner.WrittenCount);
    }

    [Fact]
    public void Advance_WhenCallsTogetherPassTheLimit_ThrowsJoseDecompressionException()
    {
        var inner = new ArrayBufferWriter<byte>();
        var writer = new DecompressionLimitWriter(inner, MaxSizeBytes);
        writer.GetSpan(MaxSizeBytes);
        writer.Advance(MaxSizeBytes - 1);

        writer.GetSpan(2);
        Assert.Throws<JoseDecompressionException>(() => writer.Advance(2));

        Assert.Equal(MaxSizeBytes - 1, inner.WrittenCount);
    }

    [Fact]
    public void Advance_WhenCountIsNegative_ThrowsArgumentOutOfRangeException()
    {
        var inner = new ArrayBufferWriter<byte>();
        var writer = new DecompressionLimitWriter(inner, MaxSizeBytes);

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() => writer.Advance(-1));
        Assert.Equal("count", exception.ParamName);
    }

    #endregion

    #region GetMemory Tests

    [Fact]
    public void GetMemory_WhenCalled_ReturnsMemoryOfTheInnerWriter()
    {
        var inner = new ArrayBufferWriter<byte>();
        var writer = new DecompressionLimitWriter(inner, MaxSizeBytes);

        var memory = writer.GetMemory(MaxSizeBytes);
        memory.Span[0] = 0x2A;
        writer.Advance(1);

        Assert.True(memory.Length >= MaxSizeBytes);
        Assert.Equal(new byte[] { 0x2A }, inner.WrittenSpan.ToArray());
    }

    #endregion

    #region GetSpan Tests

    [Fact]
    public void GetSpan_WhenCalled_ReturnsSpanOfTheInnerWriter()
    {
        var inner = new ArrayBufferWriter<byte>();
        var writer = new DecompressionLimitWriter(inner, MaxSizeBytes);

        var span = writer.GetSpan(MaxSizeBytes);
        span[0] = 0x2A;
        writer.Advance(1);

        Assert.True(span.Length >= MaxSizeBytes);
        Assert.Equal(new byte[] { 0x2A }, inner.WrittenSpan.ToArray());
    }

    #endregion
}
