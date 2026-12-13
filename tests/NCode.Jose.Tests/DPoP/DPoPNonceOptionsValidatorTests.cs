// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.DPoP;

namespace NCode.Jose.Tests.DPoP;

public class DPoPNonceOptionsValidatorTests
{
    private static DPoPNonceOptionsValidator Validator { get; } = new();

    #region Validate Tests

    [Fact]
    public void Validate_WhenOptionsAreDefault_Succeeds()
    {
        var options = new DPoPNonceOptions();

        var result = Validator.Validate(null, options);

        Assert.True(result.Succeeded);
        Assert.Equal(TimeSpan.FromMinutes(5), options.RotationPeriod);
    }

    [Theory]
    [InlineData(1L)]
    [InlineData(36_000_000_000L)]
    public void Validate_WhenRotationPeriodIsInRange_Succeeds(long ticks)
    {
        var options = new DPoPNonceOptions { RotationPeriod = TimeSpan.FromTicks(ticks) };

        var result = Validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData(36_000_000_001L)]
    public void Validate_WhenRotationPeriodIsOutOfRange_FailsNamingTheOption(long ticks)
    {
        var options = new DPoPNonceOptions { RotationPeriod = TimeSpan.FromTicks(ticks) };

        var result = Validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains(nameof(DPoPNonceOptions.RotationPeriod), result.FailureMessage);
    }

    [Fact]
    public void Validate_WhenOptionsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() => Validator.Validate(null, null!));

        Assert.Equal("options", exception.ParamName);
    }

    #endregion
}
