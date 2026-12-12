// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Secrets;

namespace NCode.Jose.Tests;

public class JoseSerializerOptionsValidatorTests
{
    private static JoseSerializerOptionsValidator Validator { get; } = new();

    #region Validate Tests

    [Fact]
    public void Validate_WhenOptionsAreDefault_Succeeds()
    {
        var result = Validator.Validate(null, new JoseSerializerOptions());

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Validate_WhenMaxDecompressedSizeBytesIsBelowOne_FailsNamingTheOption(int value)
    {
        var options = new JoseSerializerOptions { MaxDecompressedSizeBytes = value };

        var result = Validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains(
            nameof(JoseSerializerOptions.MaxDecompressedSizeBytes),
            result.FailureMessage
        );
    }

    [Fact]
    public async Task Validate_WhenRegisteredByAddJoseLibrary_RefusesALimitBelowOne()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        serviceCollection.Configure<JoseSerializerOptions>(options =>
            options.MaxDecompressedSizeBytes = 0
        );
        await using var serviceProvider = serviceCollection.BuildServiceProvider();
        var optionsAccessor = serviceProvider.GetRequiredService<IOptions<JoseSerializerOptions>>();

        var exception = Assert.Throws<OptionsValidationException>(() => optionsAccessor.Value);

        Assert.Contains(nameof(JoseSerializerOptions.MaxDecompressedSizeBytes), exception.Message);
    }

    #endregion
}
