// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using NCode.Buffers;
using NCode.Jose.StatusLists;

namespace NCode.Jose.Tests.StatusLists;

public class TokenStatusListTests
{
    // draft-ietf-oauth-status-list-21 §4.1: the compressed array of the 1-bit example, statuses
    // 1,0,0,1,1,1,0,1,1,1,0,0,0,1,0,1.
    private const string OneBitExampleHex = "78DADBB918000217015D";

    // draft-ietf-oauth-status-list-21 §4.1: the compressed array of the 2-bit example, statuses
    // 1,2,0,3,0,1,0,1,1,2,3,3.
    private const string TwoBitExampleHex = "78DA3BE9F2130003DF0207";

    private static byte[] Compress(TokenStatusList list)
    {
        var writer = BufferFactory.CreateArrayBufferWriter();
        list.Compress(writer);
        return writer.WrittenSpan.ToArray();
    }

    #region Constructor Tests

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(16)]
    public void Constructor_WhenBitsIsNotSupported_Throws(int bits)
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(() => new TokenStatusList(bits));

        Assert.Equal("bits", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenCountIsNegative_Throws()
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new TokenStatusList(1, -1)
        );

        Assert.Equal("count", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenCountNeedsMoreBytesThanAnArrayCanHold_Throws()
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new TokenStatusList(8, (long)Array.MaxLength + 1)
        );

        Assert.Equal("count", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenGivenACount_ReadsValidEverywhere()
    {
        const int count = 37;
        var list = new TokenStatusList(2, count);

        Assert.Equal(count, list.Count);
        for (var index = 0; index < count; index++)
        {
            Assert.Equal(TokenStatuses.Valid, list.GetStatus(index));
        }
    }

    [Fact]
    public void Constructor_WhenGivenNoCount_IsEmpty()
    {
        var list = new TokenStatusList(4);

        Assert.Equal(4, list.Bits);
        Assert.Equal(0, list.Count);
    }

    #endregion

    #region IsSupportedBits Tests

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    public void IsSupportedBits_WhenOneTwoFourOrEight_ReturnsTrue(int bits)
    {
        var supported = TokenStatusList.IsSupportedBits(bits);

        Assert.True(supported);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(16)]
    [InlineData(-1)]
    public void IsSupportedBits_WhenAnotherValue_ReturnsFalse(int bits)
    {
        var supported = TokenStatusList.IsSupportedBits(bits);

        Assert.False(supported);
    }

    #endregion

    #region Add Tests

    [Fact]
    public void Add_WhenCalledRepeatedly_ReturnsConsecutiveIndexes()
    {
        var list = new TokenStatusList(1);

        Assert.Equal(0, list.Add(TokenStatuses.Invalid));
        Assert.Equal(1, list.Add(TokenStatuses.Valid));
        Assert.Equal(2, list.Add(TokenStatuses.Invalid));
        Assert.Equal(3, list.Count);
    }

    [Fact]
    public void Add_WhenTheListGrowsPastItsCapacity_KeepsEveryStatus()
    {
        const int count = 1000;
        var list = new TokenStatusList(2);

        for (var index = 0; index < count; index++)
        {
            list.Add((byte)(index % 4));
        }

        for (var index = 0; index < count; index++)
        {
            Assert.Equal(index % 4, list.GetStatus(index));
        }
    }

    [Fact]
    public void Add_WhenStatusIsTooLarge_Throws()
    {
        var list = new TokenStatusList(2);

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() => list.Add(4));

        Assert.Equal("status", exception.ParamName);
    }

    #endregion

    #region SetStatus Tests

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    public void SetStatus_WhenGivenEveryIndex_ReadsBackEachValue(int bits)
    {
        const int count = 100;
        var modulus = 1 << bits;
        var list = new TokenStatusList(bits, count);

        for (var index = 0; index < count; index++)
        {
            list.SetStatus(index, (byte)(index % modulus));
        }

        for (var index = 0; index < count; index++)
        {
            Assert.Equal(index % modulus, list.GetStatus(index));
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    public void SetStatus_WhenSettingOneIndex_LeavesItsNeighbors(int bits)
    {
        const int count = 24;
        const int target = 11;
        var maxStatus = (byte)((1 << bits) - 1);
        var list = new TokenStatusList(bits, count);
        for (var index = 0; index < count; index++)
        {
            list.SetStatus(index, maxStatus);
        }

        list.SetStatus(target, TokenStatuses.Valid);

        for (var index = 0; index < count; index++)
        {
            var expected = index == target ? TokenStatuses.Valid : maxStatus;
            Assert.Equal(expected, list.GetStatus(index));
        }
    }

    [Fact]
    public void SetStatus_WhenStatusIsTooLarge_Throws()
    {
        var list = new TokenStatusList(1, 4);

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() => list.SetStatus(0, 2));

        Assert.Equal("status", exception.ParamName);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(4)]
    public void SetStatus_WhenIndexIsOutside_Throws(long index)
    {
        var list = new TokenStatusList(1, 4);

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            list.SetStatus(index, TokenStatuses.Invalid)
        );

        Assert.Equal("index", exception.ParamName);
    }

    #endregion

    #region GetStatus Tests

    [Fact]
    public void GetStatus_WhenIndexIsCount_ThrowsStatusIndexOutOfRange()
    {
        var list = new TokenStatusList(1, 4);

        var exception = Assert.Throws<StatusListException>(() => list.GetStatus(4));

        Assert.Equal(StatusListFailureCodes.StatusIndexOutOfRange, exception.FailureCode);
    }

    [Fact]
    public void GetStatus_WhenIndexIsPastADecompressedList_ThrowsStatusIndexOutOfRange()
    {
        var compressed = BinaryTextEncoding.DecodeToArray(
            OneBitExampleHex,
            BinaryTextFormat.HexUpper
        );
        var list = TokenStatusList.Decompress(
            1,
            compressed,
            TokenStatusList.DefaultMaxDecompressedSizeBytes
        );

        var exception = Assert.Throws<StatusListException>(() => list.GetStatus(list.Count));

        Assert.Equal(StatusListFailureCodes.StatusIndexOutOfRange, exception.FailureCode);
    }

    [Fact]
    public void GetStatus_WhenIndexIsNegative_Throws()
    {
        var list = new TokenStatusList(1, 4);

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() => list.GetStatus(-1));

        Assert.Equal("index", exception.ParamName);
    }

    #endregion

    #region Compress Tests

    [Fact]
    public void Compress_WhenCalled_StartsWithTheZlibHeaderOfTheSmallestSize()
    {
        var list = new TokenStatusList(1, 16);

        var compressed = Compress(list);

        Assert.Equal(0x78, compressed[0]);
        Assert.Equal(0xDA, compressed[1]);
    }

    [Fact]
    public void Compress_WhenTheDestinationHoldsBytes_AppendsAfterThem()
    {
        var list = new TokenStatusList(1, 16);
        list.SetStatus(3, TokenStatuses.Invalid);
        var writer = BufferFactory.CreateArrayBufferWriter();
        byte[] prefix = [0xAA];
        writer.Write(prefix);

        list.Compress(writer);

        var written = writer.WrittenSpan.ToArray();
        Assert.Equal(0xAA, written[0]);
        Assert.Equal(0x78, written[1]);
        Assert.Equal(0xDA, written[2]);
        var actual = TokenStatusList.Decompress(
            1,
            written.AsSpan(1),
            TokenStatusList.DefaultMaxDecompressedSizeBytes
        );
        Assert.Equal(TokenStatuses.Invalid, actual.GetStatus(3));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    public void Compress_WhenTheListIsEmpty_DecompressesToAnEmptyList(int bits)
    {
        var list = new TokenStatusList(bits);

        var compressed = Compress(list);
        var actual = TokenStatusList.Decompress(
            bits,
            compressed,
            TokenStatusList.DefaultMaxDecompressedSizeBytes
        );

        Assert.Equal(0, actual.Count);
    }

    [Fact]
    public void Compress_WhenTheDestinationIsNull_ThrowsArgumentNullException()
    {
        var list = new TokenStatusList(1, 16);

        var exception = Assert.Throws<ArgumentNullException>(() => list.Compress(null!));

        Assert.Equal("destination", exception.ParamName);
    }

    #endregion

    #region Decompress Tests

    [Fact]
    public void Decompress_WhenTheListSpansSeveralChecksumBlocks_RoundTrips()
    {
        const int count = 20_000;
        var list = new TokenStatusList(8, count);
        for (var index = 0; index < count; index++)
        {
            list.SetStatus(index, (byte)(index * 31 % 256));
        }

        var compressed = Compress(list);
        var actual = TokenStatusList.Decompress(
            8,
            compressed,
            TokenStatusList.DefaultMaxDecompressedSizeBytes
        );

        Assert.Equal(count, actual.Count);
        for (var index = 0; index < count; index++)
        {
            Assert.Equal(list.GetStatus(index), actual.GetStatus(index));
        }
    }

    [Fact]
    public void Decompress_WhenGivenTheOneBitExample_ReadsItsStatuses()
    {
        var compressed = BinaryTextEncoding.DecodeToArray(
            OneBitExampleHex,
            BinaryTextFormat.HexUpper
        );
        byte[] expected = [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1];

        var list = TokenStatusList.Decompress(
            1,
            compressed,
            TokenStatusList.DefaultMaxDecompressedSizeBytes
        );

        Assert.Equal(16, list.Count);
        for (var index = 0; index < expected.Length; index++)
        {
            Assert.Equal(expected[index], list.GetStatus(index));
        }
    }

    [Fact]
    public void Decompress_WhenGivenTheTwoBitExample_ReadsItsStatuses()
    {
        var compressed = BinaryTextEncoding.DecodeToArray(
            TwoBitExampleHex,
            BinaryTextFormat.HexUpper
        );
        byte[] expected = [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3];

        var list = TokenStatusList.Decompress(
            2,
            compressed,
            TokenStatusList.DefaultMaxDecompressedSizeBytes
        );

        Assert.Equal(12, list.Count);
        for (var index = 0; index < expected.Length; index++)
        {
            Assert.Equal(expected[index], list.GetStatus(index));
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    public void Decompress_WhenGivenACompressedList_RoundTripsEveryIndex(int bits)
    {
        const int count = 1000;
        var modulus = 1 << bits;
        var list = new TokenStatusList(bits, count);
        for (var index = 0; index < count; index++)
        {
            list.SetStatus(index, (byte)(index % modulus));
        }

        var compressed = Compress(list);
        var actual = TokenStatusList.Decompress(
            bits,
            compressed,
            TokenStatusList.DefaultMaxDecompressedSizeBytes
        );

        Assert.Equal(count, actual.Count);
        for (var index = 0; index < count; index++)
        {
            Assert.Equal(index % modulus, actual.GetStatus(index));
        }
    }

    [Fact]
    public void Decompress_WhenBitsIsNotSupported_ThrowsInvalidStatusList()
    {
        var compressed = BinaryTextEncoding.DecodeToArray(
            OneBitExampleHex,
            BinaryTextFormat.HexUpper
        );

        var exception = Assert.Throws<StatusListException>(() =>
            TokenStatusList.Decompress(
                3,
                compressed,
                TokenStatusList.DefaultMaxDecompressedSizeBytes
            )
        );

        Assert.Equal(StatusListFailureCodes.InvalidStatusList, exception.FailureCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("01020304")]
    [InlineData("78DADBB91800")]
    [InlineData("78DADBB918000217015D00")]
    public void Decompress_WhenTheStreamIsMalformed_ThrowsInvalidStatusList(string hex)
    {
        var compressed = BinaryTextEncoding.DecodeToArray(hex, BinaryTextFormat.HexUpper);

        var exception = Assert.Throws<StatusListException>(() =>
            TokenStatusList.Decompress(
                1,
                compressed,
                TokenStatusList.DefaultMaxDecompressedSizeBytes
            )
        );

        Assert.Equal(StatusListFailureCodes.InvalidStatusList, exception.FailureCode);
    }

    [Fact]
    public void Decompress_WhenTheHeaderAsksForAPresetDictionary_ThrowsInvalidStatusList()
    {
        // A zlib header with the FDICT bit set asks for a preset dictionary, which a status list never has (RFC 1950
        // section 2.2).
        var compressed = BinaryTextEncoding.DecodeToArray(
            "78200000000000",
            BinaryTextFormat.HexUpper
        );

        var exception = Assert.Throws<StatusListException>(() =>
            TokenStatusList.Decompress(
                1,
                compressed,
                TokenStatusList.DefaultMaxDecompressedSizeBytes
            )
        );

        Assert.Equal(StatusListFailureCodes.InvalidStatusList, exception.FailureCode);
    }

    [Fact]
    public void Decompress_WhenTheListExceedsTheDefaultLimit_ThrowsStatusListTooLarge()
    {
        const int sixteenMebibytes = 16 * 1024 * 1024;
        var compressed = Compress(new TokenStatusList(8, sixteenMebibytes));

        var exception = Assert.Throws<StatusListException>(() =>
            TokenStatusList.Decompress(
                8,
                compressed,
                TokenStatusList.DefaultMaxDecompressedSizeBytes
            )
        );

        Assert.Equal(StatusListFailureCodes.StatusListTooLarge, exception.FailureCode);
    }

    [Fact]
    public void Decompress_WhenTheListIsExactlyTheLimit_ReadsIt()
    {
        const int size = 4096;
        var compressed = Compress(new TokenStatusList(8, size));

        var list = TokenStatusList.Decompress(8, compressed, size);

        Assert.Equal(size, list.Count);
    }

    [Fact]
    public void Decompress_WhenTheListExceedsTheLimitByOne_ThrowsStatusListTooLarge()
    {
        const int size = 4096;
        var compressed = Compress(new TokenStatusList(8, size));

        var exception = Assert.Throws<StatusListException>(() =>
            TokenStatusList.Decompress(8, compressed, size - 1)
        );

        Assert.Equal(StatusListFailureCodes.StatusListTooLarge, exception.FailureCode);
    }

    [Fact]
    public void Decompress_WhenTheLimitIsZero_Throws()
    {
        var compressed = BinaryTextEncoding.DecodeToArray(
            OneBitExampleHex,
            BinaryTextFormat.HexUpper
        );

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            TokenStatusList.Decompress(1, compressed, 0)
        );

        Assert.Equal("maxDecompressedSizeBytes", exception.ParamName);
    }

    #endregion
}
