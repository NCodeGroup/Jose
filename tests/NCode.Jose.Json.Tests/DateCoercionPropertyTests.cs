// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using FsCheck;
using FsCheck.Fluent;
using FsCheck.Xunit;

namespace NCode.Jose.Json.Tests;

/// <summary>
/// Checks the coercion of an RFC 7519 <c>NumericDate</c> on the seconds and texts FsCheck generates: every second
/// <see cref="DateTimeOffset"/> can hold converts and parses back to itself, every other value is refused, and no text
/// throws.
/// </summary>
// See project-template ADR-0911 and ADR-1724.
public class DateCoercionPropertyTests
{
    /// <summary>
    /// The seed and odd gamma that replay one fixed run of each property.
    /// </summary>
    private const string Replay = "1594,1597";

    /// <summary>
    /// The earliest Unix second <see cref="DateTimeOffset"/> can hold.
    /// </summary>
    private const long MinSeconds = -62_135_596_800;

    /// <summary>
    /// The latest Unix second <see cref="DateTimeOffset"/> can hold.
    /// </summary>
    private const long MaxSeconds = 253_402_300_799;

    /// <summary>
    /// Gets the generator of non-negative 62-bit numbers, from two non-negative 31-bit halves.
    /// </summary>
    private static Gen<long> Offsets { get; } =
        Gen.Zip(Gen.Choose(0, int.MaxValue), Gen.Choose(0, int.MaxValue))
            .Select(halves => ((long)halves.Item1 << 31) | (uint)halves.Item2);

    /// <summary>
    /// Gets the generator of the seconds <see cref="DateTimeOffset"/> can hold.
    /// </summary>
    private static Arbitrary<long> SecondsInRange { get; } =
        Offsets
            .Select(offset => MinSeconds + (offset % (MaxSeconds - MinSeconds + 1)))
            .ToArbitrary();

    /// <summary>
    /// Gets the generator of the seconds past the latest <see cref="DateTimeOffset"/> can hold.
    /// </summary>
    private static Arbitrary<long> SecondsPastTheRange { get; } =
        Offsets.Select(offset => MaxSeconds + 1 + offset).ToArbitrary();

    #region TryFromNumericDate Tests

    [Property(Replay = Replay)]
    public Property TryFromNumericDate_WhenSecondsInRange_ReturnsTheUtcInstantOfTheSeconds() =>
        Prop.ForAll(SecondsInRange, seconds =>
            DateCoercion.TryFromNumericDate(seconds, out var value)
            && value.Offset == TimeSpan.Zero
            && value.ToUnixTimeSeconds() == seconds
        );

    [Property(Replay = Replay)]
    public Property TryFromNumericDate_WhenSecondsPastTheRange_ReturnsFalse() =>
        Prop.ForAll(SecondsPastTheRange, seconds =>
            !DateCoercion.TryFromNumericDate(seconds, out _)
            && !DateCoercion.TryFromNumericDate(-seconds, out _)
        );

    [Property(Replay = Replay)]
    public bool TryFromNumericDate_WhenAnyDouble_ConvertsOnlyAFiniteSecondInRange(double seconds)
    {
        var converted = DateCoercion.TryFromNumericDate(seconds, out _);
        var wholeSeconds = Math.Floor(seconds);
        var expected =
            double.IsFinite(seconds) && wholeSeconds >= MinSeconds && wholeSeconds <= MaxSeconds;
        return converted == expected;
    }

    #endregion

    #region TryParseNumericDate Tests

    [Property(Replay = Replay)]
    public Property TryParseNumericDate_WhenTheTextOfSecondsInRange_ReturnsTheirInstant() =>
        Prop.ForAll(SecondsInRange, seconds =>
            DateCoercion.TryParseNumericDate(
                seconds.ToString(CultureInfo.InvariantCulture),
                out var value
            )
            && value.ToUnixTimeSeconds() == seconds
        );

    [Property(Replay = Replay)]
    public bool TryParseNumericDate_WhenAnyText_ReturnsWithoutThrowing(string? text)
    {
        var parsed = DateCoercion.TryParseNumericDate(text, out var value);
        return parsed || value == default;
    }

    #endregion
}
