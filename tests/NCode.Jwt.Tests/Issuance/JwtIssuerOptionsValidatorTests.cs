// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose;
using NCode.Jwt.Issuance;
using NCode.Secrets;

namespace NCode.Jwt.Tests.Issuance;

/// <summary>
/// Tests the <see cref="JwtIssuerOptionsValidator"/> class.
/// </summary>
public class JwtIssuerOptionsValidatorTests
{
    /// <summary>
    /// Gets the validator under test.
    /// </summary>
    private static JwtIssuerOptionsValidator Validator { get; } = new();

    /// <summary>
    /// Creates the services of the JWT library with the issuer options the callback configures.
    /// </summary>
    /// <param name="configureOptions">The callback that configures the issuer options.</param>
    /// <returns>The service collection.</returns>
    private static ServiceCollection CreateServiceCollection(
        Action<JwtIssuerOptions> configureOptions
    )
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary(configureOptions);
        return serviceCollection;
    }

    #region Validate Tests

    [Fact]
    public void Validate_WhenOptionsAreDefault_Succeeds()
    {
        var result = Validator.Validate(null, new JwtIssuerOptions());

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Validate_WhenTheDefaultTokenLifetimeIsNotPositive_FailsNamingTheOption(int seconds)
    {
        var options = new JwtIssuerOptions { DefaultTokenLifetime = TimeSpan.FromSeconds(seconds) };

        var result = Validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains(nameof(JwtIssuerOptions.DefaultTokenLifetime), result.FailureMessage);
    }

    [Fact]
    public void Validate_WhenOptionsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() => Validator.Validate(null, null!));

        Assert.Equal("options", exception.ParamName);
    }

    [Fact]
    public async Task Validate_WhenTheHostStartsWithALifetimeOfZero_FailsTheHost()
    {
        var serviceCollection = CreateServiceCollection(options =>
            options.DefaultTokenLifetime = TimeSpan.Zero
        );
        await using var serviceProvider = serviceCollection.BuildServiceProvider();
        var startupValidator = serviceProvider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);

        Assert.Contains(nameof(JwtIssuerOptions.DefaultTokenLifetime), exception.Message);
    }

    [Fact]
    public async Task Validate_WhenTheHostStartsWithAPositiveLifetime_StartsTheHost()
    {
        var serviceCollection = CreateServiceCollection(options =>
            options.DefaultTokenLifetime = TimeSpan.FromMinutes(5)
        );
        await using var serviceProvider = serviceCollection.BuildServiceProvider();
        var startupValidator = serviceProvider.GetRequiredService<IStartupValidator>();

        startupValidator.Validate();

        var options = serviceProvider.GetRequiredService<IOptions<JwtIssuerOptions>>().Value;
        Assert.Equal(TimeSpan.FromMinutes(5), options.DefaultTokenLifetime);
    }

    #endregion
}
