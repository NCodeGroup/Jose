// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

/// <summary>
/// Provides tests for <see cref="JwtValidationParametersExtensions"/>.
/// </summary>
public sealed class JwtValidationParametersExtensionsTests
{
    #region ValidateTokenLifeTime Tests

    [Fact]
    public void ValidateTokenLifeTime_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateTokenLifeTime()
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateTokenLifeTime_WhenTheCallbackIsNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateTokenLifeTime(null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    public void ValidateTokenLifeTime_WhenTheMaxLifetimeIsNotPositive_ThrowsArgumentException(
        long ticks
    )
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateTokenLifeTime(options =>
                options.MaxLifetime = TimeSpan.FromTicks(ticks)
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
        Assert.StartsWith("The maximum lifetime must be positive.", exception.Message);
        Assert.Empty(parameters.Requirements);
    }

    [Fact]
    public void ValidateTokenLifeTime_WhenTheMaxLifetimeIsPositive_AddsItsRequirement()
    {
        var parameters = new JwtValidationParameters();

        parameters.ValidateTokenLifeTime(options => options.MaxLifetime = TimeSpan.FromTicks(1));

        var requirement = Assert.IsType<TokenLifetimeRequirement>(
            Assert.Single(parameters.Requirements)
        );
        Assert.Equal(TimeSpan.FromTicks(1), requirement.MaxLifetime);
    }

    #endregion
}
