// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Caching;

namespace NCode.Jose.Discovery.Tests.Caching;

/// <summary>
/// Provides unit tests for the <see cref="ExpiryTime"/> class.
/// </summary>
public class ExpiryTimeTests
{
    #region Add Tests

    [Fact]
    public void Add_WhenTheSumFits_ReturnsIt()
    {
        var start = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

        var result = ExpiryTime.Add(start, TimeSpan.FromHours(1));

        Assert.Equal(new DateTimeOffset(2026, 6, 15, 13, 0, 0, TimeSpan.Zero), result);
    }

    [Fact]
    public void Add_WhenTheSumPassesTheLastInstant_ReturnsTheLastInstant()
    {
        var start = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

        var result = ExpiryTime.Add(start, TimeSpan.MaxValue);

        Assert.Equal(DateTimeOffset.MaxValue, result);
    }

    #endregion
}
