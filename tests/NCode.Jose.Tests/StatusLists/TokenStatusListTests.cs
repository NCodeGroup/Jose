// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.StatusLists;

namespace NCode.Jose.Tests.StatusLists;

public class TokenStatusListTests
{
    #region Constructor Tests

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(16)]
    public void Constructor_WhenBitsIsNotSupported_Throws(int bits)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new TokenStatusList(bits));
    }

    [Fact]
    public void Constructor_WhenCountIsNegative_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new TokenStatusList(1, -1));
    }

    [Fact]
    public void Constructor_WhenCountNeedsMoreBytesThanAnArrayCanHold_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new TokenStatusList(8, (long)Array.MaxLength + 1)
        );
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

        Assert.Throws<ArgumentOutOfRangeException>(() => list.Add(4));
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

        Assert.Throws<ArgumentOutOfRangeException>(() => list.SetStatus(0, 2));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(4)]
    public void SetStatus_WhenIndexIsOutside_Throws(long index)
    {
        var list = new TokenStatusList(1, 4);

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            list.SetStatus(index, TokenStatuses.Invalid)
        );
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
    public void GetStatus_WhenIndexIsNegative_Throws()
    {
        var list = new TokenStatusList(1, 4);

        Assert.Throws<ArgumentOutOfRangeException>(() => list.GetStatus(-1));
    }

    #endregion
}
