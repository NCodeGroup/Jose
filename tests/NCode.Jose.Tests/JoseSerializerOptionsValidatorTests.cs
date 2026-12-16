// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Secrets;

namespace NCode.Jose.Tests;

public class JoseSerializerOptionsValidatorTests
{
    private static JoseSerializerOptionsValidator Validator { get; } = new();

    private static ServiceCollection CreateServiceCollection()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        return serviceCollection;
    }

    // Sets the limit that the property names, so one test covers each limit.
    private static void SetLimit(JoseSerializerOptions options, string property, int value)
    {
        var propertyInfo = typeof(JoseSerializerOptions).GetProperty(property);
        Assert.NotNull(propertyInfo);
        propertyInfo.SetValue(options, value);
    }

    #region Validate Tests

    [Fact]
    public void Validate_WhenOptionsAreDefault_Succeeds()
    {
        var result = Validator.Validate(null, new JoseSerializerOptions());

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenMaxDecompressedSizeBytesIsOne_Succeeds()
    {
        var options = new JoseSerializerOptions { MaxDecompressedSizeBytes = 1 };

        var result = Validator.Validate(null, options);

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
    public void Validate_WhenMaxSignaturesAndMaxRecipientsAreOne_Succeeds()
    {
        var options = new JoseSerializerOptions { MaxSignatures = 1, MaxRecipients = 1 };

        var result = Validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(nameof(JoseSerializerOptions.MaxSignatures), 0)]
    [InlineData(nameof(JoseSerializerOptions.MaxSignatures), -1)]
    [InlineData(nameof(JoseSerializerOptions.MaxRecipients), 0)]
    [InlineData(nameof(JoseSerializerOptions.MaxRecipients), -1)]
    public void Validate_WhenMaxSignaturesOrMaxRecipientsIsBelowOne_FailsNamingTheOption(
        string property,
        int value
    )
    {
        var options = new JoseSerializerOptions();
        SetLimit(options, property, value);

        var result = Validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains(
            $"{nameof(JoseSerializerOptions)}.{property} must be at least 1; it is {value}.",
            result.FailureMessage
        );
    }

    [Fact]
    public void Validate_WhenEveryLimitIsBelowOne_FailsNamingEachOption()
    {
        var options = new JoseSerializerOptions
        {
            MaxDecompressedSizeBytes = 0,
            MaxSignatures = 0,
            MaxRecipients = 0,
        };

        var result = Validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains(
            nameof(JoseSerializerOptions.MaxDecompressedSizeBytes),
            result.FailureMessage
        );
        Assert.Contains(nameof(JoseSerializerOptions.MaxSignatures), result.FailureMessage);
        Assert.Contains(nameof(JoseSerializerOptions.MaxRecipients), result.FailureMessage);
    }

    [Fact]
    public void Validate_WhenOptionsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() => Validator.Validate(null, null!));

        Assert.Equal("options", exception.ParamName);
    }

    [Fact]
    public async Task Validate_WhenRegisteredByAddJoseLibrary_RefusesALimitBelowOne()
    {
        var serviceCollection = CreateServiceCollection();
        serviceCollection.Configure<JoseSerializerOptions>(options =>
            options.MaxDecompressedSizeBytes = 0
        );
        await using var serviceProvider = serviceCollection.BuildServiceProvider();
        var optionsAccessor = serviceProvider.GetRequiredService<IOptions<JoseSerializerOptions>>();

        var exception = Assert.Throws<OptionsValidationException>(() => optionsAccessor.Value);

        Assert.Contains(nameof(JoseSerializerOptions.MaxDecompressedSizeBytes), exception.Message);
    }

    [Fact]
    public async Task Validate_WhenTheHostStartsWithALimitBelowOne_FailsTheHost()
    {
        var serviceCollection = CreateServiceCollection();
        serviceCollection.Configure<JoseSerializerOptions>(options =>
            options.MaxDecompressedSizeBytes = 0
        );
        await using var serviceProvider = serviceCollection.BuildServiceProvider();
        var startupValidator = serviceProvider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);

        Assert.Contains(nameof(JoseSerializerOptions.MaxDecompressedSizeBytes), exception.Message);
    }

    [Theory]
    [InlineData(nameof(JoseSerializerOptions.MaxSignatures))]
    [InlineData(nameof(JoseSerializerOptions.MaxRecipients))]
    public async Task Validate_WhenTheHostStartsWithASignatureOrRecipientLimitBelowOne_FailsTheHost(
        string property
    )
    {
        var serviceCollection = CreateServiceCollection();
        serviceCollection.Configure<JoseSerializerOptions>(options =>
            SetLimit(options, property, 0)
        );
        await using var serviceProvider = serviceCollection.BuildServiceProvider();
        var startupValidator = serviceProvider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);

        Assert.Contains(
            $"{nameof(JoseSerializerOptions)}.{property} must be at least 1",
            exception.Message
        );
    }

    [Fact]
    public async Task Validate_WhenTheHostStartsWithTheDefaultLimit_StartsTheHost()
    {
        await using var serviceProvider = CreateServiceCollection().BuildServiceProvider();
        var startupValidator = serviceProvider.GetRequiredService<IStartupValidator>();

        var exception = Record.Exception(startupValidator.Validate);

        Assert.Null(exception);
    }

    #endregion
}
