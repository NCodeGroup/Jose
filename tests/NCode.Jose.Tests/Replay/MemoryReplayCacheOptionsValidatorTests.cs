// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Replay;

namespace NCode.Jose.Tests.Replay;

public class MemoryReplayCacheOptionsValidatorTests
{
    private static MemoryReplayCacheOptionsValidator Validator { get; } = new();

    #region Validate Tests

    [Fact]
    public void Validate_WhenOptionsAreDefault_Succeeds()
    {
        var options = new MemoryReplayCacheOptions();

        var result = Validator.Validate(null, options);

        Assert.True(result.Succeeded);
        Assert.Equal(100_000, options.MaxEntries);
    }

    [Fact]
    public void Validate_WhenMaxEntriesIsOne_Succeeds()
    {
        var options = new MemoryReplayCacheOptions { MaxEntries = 1 };

        var result = Validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Validate_WhenMaxEntriesIsBelowOne_FailsNamingTheOption(int value)
    {
        var options = new MemoryReplayCacheOptions { MaxEntries = value };

        var result = Validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains(nameof(MemoryReplayCacheOptions.MaxEntries), result.FailureMessage);
    }

    [Fact]
    public void Validate_WhenOptionsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() => Validator.Validate(null, null!));

        Assert.Equal("options", exception.ParamName);
    }

    #endregion
}
