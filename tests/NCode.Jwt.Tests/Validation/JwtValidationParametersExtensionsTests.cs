// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

/// <summary>
/// Provides tests for <see cref="JwtValidationParametersExtensions"/>.
/// </summary>
public sealed class JwtValidationParametersExtensionsTests
{
    #region UseValidationKeys Tests

    [Fact]
    public void UseValidationKeys_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.UseValidationKeys([])
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void UseValidationKeys_WhenTheKeysAreNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();
        IEnumerable<SecretKey> secretKeys = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.UseValidationKeys(secretKeys)
        );

        Assert.Equal("secretKeys", exception.ParamName);
    }

    [Fact]
    public void UseValidationKeys_WhenAKeyIsNull_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.UseValidationKeys([null!])
        );

        Assert.Equal("secretKeys", exception.ParamName);
        Assert.StartsWith("A secret key is null.", exception.Message);
        Assert.Null(parameters.ValidationKeys);
    }

    #endregion

    #region UseDecryptionKeys Tests

    [Fact]
    public void UseDecryptionKeys_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.UseDecryptionKeys([])
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void UseDecryptionKeys_WhenTheKeysAreNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();
        IEnumerable<SecretKey> secretKeys = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.UseDecryptionKeys(secretKeys)
        );

        Assert.Equal("secretKeys", exception.ParamName);
    }

    [Fact]
    public void UseDecryptionKeys_WhenAKeyIsNull_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.UseDecryptionKeys([null!])
        );

        Assert.Equal("secretKeys", exception.ParamName);
        Assert.StartsWith("A secret key is null.", exception.Message);
        Assert.Null(parameters.DecryptionKeys);
    }

    #endregion

    #region AddRequirement Tests

    [Fact]
    public void AddRequirement_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.AddRequirement(new TokenReplayRequirement())
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void AddRequirement_WhenTheRequirementIsNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.AddRequirement(null!)
        );

        Assert.Equal("requirement", exception.ParamName);
        Assert.Empty(parameters.Requirements);
    }

    #endregion

    #region RequireAssertion Tests

    [Fact]
    public void RequireAssertion_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.RequireAssertion(static (_, _) => ValueTask.FromResult(true))
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void RequireAssertion_WhenTheAssertionIsNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.RequireAssertion(null!)
        );

        Assert.Equal("assertion", exception.ParamName);
        Assert.Empty(parameters.Requirements);
    }

    #endregion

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
