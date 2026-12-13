// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.Validation;

// The bounds saturate at DateTimeOffset's range, so a clock skew near TimeSpan.MaxValue cannot overflow. See ADR-1587.
/// <summary>
/// Computes the time bounds a clock skew widens, clipped to the instants a <see cref="DateTimeOffset"/> holds.
/// </summary>
internal static class ClockSkewBounds
{
    /// <summary>
    /// Gets the latest start a token or certificate may carry: the validation time plus the clock skew, or
    /// <see cref="DateTimeOffset.MaxValue"/> where that sum would pass it.
    /// </summary>
    /// <param name="nowTicks">The validation time, in UTC ticks.</param>
    /// <param name="clockSkew">The clock skew, which is not negative.</param>
    /// <returns>The latest start, in UTC ticks.</returns>
    public static long GetLatestStartTicks(long nowTicks, TimeSpan clockSkew) =>
        clockSkew.Ticks > DateTimeOffset.MaxValue.UtcTicks - nowTicks
            ? DateTimeOffset.MaxValue.UtcTicks
            : nowTicks + clockSkew.Ticks;

    /// <summary>
    /// Gets the earliest end a key may carry: the validation time less the clock skew, or
    /// <see cref="DateTimeOffset.MinValue"/> where that difference would pass it.
    /// </summary>
    /// <param name="now">The validation time.</param>
    /// <param name="clockSkew">The clock skew, which is not negative.</param>
    /// <returns>The earliest end.</returns>
    public static DateTimeOffset GetEarliestEnd(DateTimeOffset now, TimeSpan clockSkew) =>
        now - DateTimeOffset.MinValue <= clockSkew ? DateTimeOffset.MinValue : now - clockSkew;

    /// <summary>
    /// Gets the end plus the clock skew, or <see cref="DateTimeOffset.MaxValue"/> where that sum would pass it.
    /// </summary>
    /// <param name="end">The end, such as a token's <c>exp</c>.</param>
    /// <param name="clockSkew">The clock skew, which is not negative.</param>
    /// <returns>The latest accepted instant.</returns>
    public static DateTimeOffset GetLatestEnd(DateTimeOffset end, TimeSpan clockSkew) =>
        DateTimeOffset.MaxValue - end <= clockSkew ? DateTimeOffset.MaxValue : end + clockSkew;
}
