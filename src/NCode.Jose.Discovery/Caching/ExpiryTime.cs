// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Caching;

/// <summary>
/// Computes expiry times without overflowing.
/// </summary>
internal static class ExpiryTime
{
    /// <summary>
    /// Adds a span to a start time, holding the sum at the last instant a <see cref="DateTimeOffset"/> can state.
    /// </summary>
    /// <param name="start">The time to add to.</param>
    /// <param name="span">The span to add.</param>
    /// <returns>The sum, or <see cref="DateTimeOffset.MaxValue"/> when the sum would pass it.</returns>
    public static DateTimeOffset Add(DateTimeOffset start, TimeSpan span)
    {
        var remaining = DateTimeOffset.MaxValue - start;
        return span > remaining ? DateTimeOffset.MaxValue : start + span;
    }
}
