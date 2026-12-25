// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose;

/// <summary>
/// Adds a span to an instant without overflowing: a sum that would pass the last instant a
/// <see cref="DateTimeOffset"/> holds is that instant, so a lifetime or a clock skew near
/// <see cref="TimeSpan.MaxValue"/> never throws.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1587.
[PublicAPI]
public static class SaturatingTime
{
    /// <summary>
    /// Adds a span to an instant, holding the sum at <see cref="DateTimeOffset.MaxValue"/>.
    /// </summary>
    /// <param name="start">The instant to add to, such as a token's <c>exp</c>.</param>
    /// <param name="span">The span to add, such as a lifetime or a clock skew, which is not negative.</param>
    /// <returns>The sum, or <see cref="DateTimeOffset.MaxValue"/> when the sum would pass it.</returns>
    public static DateTimeOffset Add(DateTimeOffset start, TimeSpan span) =>
        DateTimeOffset.MaxValue - start <= span ? DateTimeOffset.MaxValue : start + span;
}
