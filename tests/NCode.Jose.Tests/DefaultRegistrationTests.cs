// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Registration;
using NCode.Secrets;

namespace NCode.Jose.Tests;

public class DefaultRegistrationTests
{
    private static ServiceProvider BuildProvider(
        Action<IServiceCollection> configure,
        bool validateOnBuild = true
    )
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        configure(serviceCollection);
        var providerOptions = new ServiceProviderOptions
        {
            ValidateOnBuild = validateOnBuild,
            ValidateScopes = true,
        };
        return serviceCollection.BuildServiceProvider(providerOptions);
    }

    #region AddJoseLibrary Tests

    [Fact]
    public async Task AddJoseLibrary_WhenCallbackGiven_AppliesItToTheSerializerOptions()
    {
        await using var provider = BuildProvider(serviceCollection =>
            serviceCollection
                .AddSecretsLibrary()
                .AddJoseLibrary(options => options.MaxRecipients = 4)
        );

        var options = provider.GetRequiredService<IOptions<JoseSerializerOptions>>().Value;

        Assert.Equal(4, options.MaxRecipients);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenCalledWithoutCallback_KeepsTheDefaults()
    {
        await using var provider = BuildProvider(serviceCollection =>
            serviceCollection.AddSecretsLibrary().AddJoseLibrary()
        );

        var options = provider.GetRequiredService<IOptions<JoseSerializerOptions>>().Value;

        Assert.Equal(16, options.MaxRecipients);
    }

    [Fact]
    public async Task AddJoseLibrary_WhenCallbackIsValid_PassesStartupValidation()
    {
        await using var provider = BuildProvider(serviceCollection =>
            serviceCollection
                .AddSecretsLibrary()
                .AddJoseLibrary(options => options.MaxRecipients = 4)
        );

        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        startupValidator.Validate();
    }

    [Fact]
    public async Task AddJoseLibrary_WhenCallbackIsInvalid_FailsAtStartupNamingTheProperty()
    {
        await using var provider = BuildProvider(serviceCollection =>
            serviceCollection
                .AddSecretsLibrary()
                .AddJoseLibrary(options => options.MaxRecipients = 0)
        );

        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);
        Assert.Contains("MaxRecipients", exception.Message);
    }

    [Fact]
    public void AddJoseLibrary_WhenCallbackIsNull_Throws()
    {
        var builder = new ServiceCollection().AddSecretsLibrary();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJoseLibrary(configureOptions: null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public void AddJoseLibrary_WhenBuilderIsNull_Throws()
    {
        IServiceBuilder<SecretsLibrary> builder = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJoseLibrary(static _ => { })
        );

        Assert.Equal("builder", exception.ParamName);
    }

    #endregion
}
