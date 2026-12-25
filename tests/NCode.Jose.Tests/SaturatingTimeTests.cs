// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Tests;

/// <summary>
/// Tests the <see cref="SaturatingTime"/> class.
/// </summary>
public class SaturatingTimeTests
{
    #region Add Tests

    [Fact]
    public void Add_WhenTheSumFits_ReturnsIt()
    {
        var start = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

        var result = SaturatingTime.Add(start, TimeSpan.FromHours(1));

        Assert.Equal(new DateTimeOffset(2026, 6, 15, 13, 0, 0, TimeSpan.Zero), result);
    }

    [Fact]
    public void Add_WhenTheSumIsTheLastInstant_ReturnsTheLastInstant()
    {
        var start = DateTimeOffset.MaxValue - TimeSpan.FromSeconds(1);

        var result = SaturatingTime.Add(start, TimeSpan.FromSeconds(1));

        Assert.Equal(DateTimeOffset.MaxValue, result);
    }

    [Fact]
    public void Add_WhenTheSumPassesTheLastInstant_ReturnsTheLastInstant()
    {
        var start = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

        var result = SaturatingTime.Add(start, TimeSpan.MaxValue);

        Assert.Equal(DateTimeOffset.MaxValue, result);
    }

    [Fact]
    public void Add_WhenTheStartIsTheLastInstant_ReturnsTheLastInstant()
    {
        var result = SaturatingTime.Add(DateTimeOffset.MaxValue, TimeSpan.Zero);

        Assert.Equal(DateTimeOffset.MaxValue, result);
    }

    #endregion
}
