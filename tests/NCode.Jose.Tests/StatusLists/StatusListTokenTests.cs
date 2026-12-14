// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.StatusLists;

namespace NCode.Jose.Tests.StatusLists;

public class StatusListTokenTests
{
    #region IsValidTimeToLive Tests

    [Theory]
    [InlineData(1)]
    [InlineData(43200)]
    public void IsValidTimeToLive_WhenPositiveWholeSeconds_ReturnsTrue(double seconds)
    {
        var timeToLive = TimeSpan.FromSeconds(seconds);

        var valid = StatusListToken.IsValidTimeToLive(timeToLive);

        Assert.True(valid);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    [InlineData(1.5)]
    public void IsValidTimeToLive_WhenNotPositiveWholeSeconds_ReturnsFalse(double seconds)
    {
        var timeToLive = TimeSpan.FromSeconds(seconds);

        var valid = StatusListToken.IsValidTimeToLive(timeToLive);

        Assert.False(valid);
    }

    #endregion

    #region TryGetTimeToLive Tests

    [Theory]
    [InlineData(1L)]
    [InlineData(60L)]
    [InlineData(922337203685L)]
    public void TryGetTimeToLive_WhenPositive_ReturnsTheSeconds(long seconds)
    {
        var converted = StatusListToken.TryGetTimeToLive(seconds, out var timeToLive);

        Assert.True(converted);
        Assert.Equal(TimeSpan.FromSeconds(seconds), timeToLive);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData(922337203686L)]
    [InlineData(long.MaxValue)]
    public void TryGetTimeToLive_WhenNotPositiveOrPastATimeSpan_ReturnsFalse(long seconds)
    {
        var converted = StatusListToken.TryGetTimeToLive(seconds, out var timeToLive);

        Assert.False(converted);
        Assert.Equal(TimeSpan.Zero, timeToLive);
    }

    #endregion
}
