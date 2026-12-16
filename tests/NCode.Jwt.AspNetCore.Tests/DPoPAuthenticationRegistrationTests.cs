// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.AspNetCore.Authentication;
using NCode.Jwt.Validation;
using NCode.Registration;
using NCode.Secrets;

namespace NCode.Jwt.AspNetCore.Tests;

public class DPoPAuthenticationRegistrationTests
{
    private const string Scheme = "Api";

    private static void StatePolicy(DPoPAuthenticationOptions options)
    {
        options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
        options.ValidationParameters.ValidateIssuer("https://issuer.example");
        options.ValidationParameters.ValidateAudience("https://api.example");
        options.ValidationParameters.ValidateTokenLifetime();
        options.ProofAlgorithms = ["ES256"];
    }

    private static ServiceCollection CreateServices(out IServiceBuilder<JwtLibrary> jwt)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        jwt = services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        return services;
    }

    private static ServiceProvider BuildProvider(
        Action<DPoPAuthenticationOptions> configure,
        out IServiceBuilder<JwtLibrary> jwt
    )
    {
        var services = CreateServices(out jwt);
        services.AddAuthentication().AddDPoPAuthentication(jwt, Scheme, configure);
        return services.BuildServiceProvider();
    }

    #region AddDPoPAuthentication Tests

    [Fact]
    public async Task AddDPoPAuthentication_WhenCalled_RegistersTheSchemeWithItsHandler()
    {
        await using var provider = BuildProvider(StatePolicy, out _);

        var options = provider.GetRequiredService<IOptions<AuthenticationOptions>>().Value;

        var scheme = Assert.Single(options.Schemes, candidate => candidate.Name == Scheme);
        Assert.Equal(typeof(DPoPAuthenticationHandler), scheme.HandlerType);
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenThePolicyIsStated_PassesTheStartupValidation()
    {
        await using var provider = BuildProvider(StatePolicy, out _);

        provider.GetRequiredService<IStartupValidator>().Validate();
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenNoPolicyIsStated_FailsTheStartupValidationNamingTheScheme()
    {
        await using var provider = BuildProvider(_ => { }, out _);

        var exception = Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );

        Assert.Equal(5, exception.Failures.Count());
        Assert.All(exception.Failures, failure =>
            Assert.StartsWith("The DPoP authentication scheme 'Api' states no ", failure)
        );
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenTheClockSkewIsNegative_FailsTheStartupValidationNamingIt()
    {
        await using var provider = BuildProvider(
            options =>
            {
                options.ValidationParameters = new JwtValidationParameters
                {
                    ClockSkew = TimeSpan.FromTicks(-1),
                };
                StatePolicy(options);
            },
            out _
        );

        var exception = Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );

        Assert.Contains(exception.Failures, failure =>
            failure.StartsWith(
                "The DPoP authentication scheme 'Api' states a ClockSkew of ",
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenAProofAlgorithmIsNotRegistered_FailsTheStartupValidationNamingIt()
    {
        await using var provider = BuildProvider(
            options =>
            {
                StatePolicy(options);
                options.ProofAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256];
            },
            out _
        );

        var exception = Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );

        var failure = Assert.Single(exception.Failures);
        Assert.StartsWith(
            "The DPoP authentication scheme 'Api' states the proof algorithm 'HS256', which is not a registered asymmetric signature algorithm",
            failure,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenASignatureAlgorithmIsNotRegistered_FailsTheStartupValidationNamingIt()
    {
        await using var provider = BuildProvider(
            options =>
            {
                StatePolicy(options);
                options.ValidationParameters.ValidSignatureAlgorithms = ["HS265"];
            },
            out _
        );

        var exception = Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );

        var failure = Assert.Single(exception.Failures);
        Assert.StartsWith(
            "The DPoP authentication scheme 'Api' states the signature algorithm 'HS265', which is not registered",
            failure,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenTheMaxAgeIsNegative_FailsTheStartupValidationNamingIt()
    {
        await using var provider = BuildProvider(
            options =>
            {
                StatePolicy(options);
                options.ValidationParameters.Requirements.Add(
                    new AuthenticationTimeRequirement(TimeSpan.FromTicks(-1), TimeSpan.Zero)
                );
            },
            out _
        );

        var exception = Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );

        var failure = Assert.Single(exception.Failures);
        Assert.StartsWith(
            "The DPoP authentication scheme 'Api' states an AuthenticationTimeRequirement whose MaxAge is ",
            failure,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheJwtLibraryIsNull_Throws()
    {
        var builder = new ServiceCollection().AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPAuthentication(null!, Scheme, StatePolicy)
        );

        Assert.Equal("jwtLibrary", exception.ParamName);
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheBuilderIsNull_Throws()
    {
        CreateServices(out var jwt);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            ((AuthenticationBuilder)null!).AddDPoPAuthentication(jwt, Scheme, StatePolicy)
        );

        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheConfigureOptionsIsNull_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPAuthentication(jwt, Scheme, (Action<DPoPAuthenticationOptions>)null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheSchemeIsNull_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPAuthentication(jwt, null!, StatePolicy)
        );

        Assert.Equal("authenticationScheme", exception.ParamName);
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheSchemeIsEmpty_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentException>(() =>
            builder.AddDPoPAuthentication(jwt, string.Empty, StatePolicy)
        );

        Assert.Equal("authenticationScheme", exception.ParamName);
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenNoSchemeIsNamed_RegistersTheDPoPScheme()
    {
        var services = CreateServices(out var jwt);
        services.AddAuthentication().AddDPoPAuthentication(jwt, StatePolicy);
        await using var provider = services.BuildServiceProvider();

        var options = provider.GetRequiredService<IOptions<AuthenticationOptions>>().Value;

        var scheme = Assert.Single(options.Schemes, candidate =>
            candidate.Name == DPoPAuthenticationDefaults.AuthenticationScheme
        );
        Assert.Equal(typeof(DPoPAuthenticationHandler), scheme.HandlerType);
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenTwoSchemesAreAdded_RegistersOneValidator()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();
        builder.AddDPoPAuthentication(jwt, Scheme, StatePolicy);
        builder.AddDPoPAuthentication(jwt, "Admin", StatePolicy);
        await using var provider = services.BuildServiceProvider();

        var validators = provider
            .GetServices<IValidateOptions<DPoPAuthenticationOptions>>()
            .OfType<DPoPAuthenticationOptionsValidator>();

        Assert.Single(validators);
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenTwoSchemesAreAdded_ChecksTheOptionsOfEach()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();
        builder.AddDPoPAuthentication(jwt, Scheme, StatePolicy);
        builder.AddDPoPAuthentication(jwt, "Admin", _ => { });
        await using var provider = services.BuildServiceProvider();

        var exception = Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );

        Assert.Equal(5, exception.Failures.Count());
        Assert.All(exception.Failures, failure =>
            Assert.StartsWith("The DPoP authentication scheme 'Admin' states no ", failure)
        );
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenTheActionTakesServices_PassesItTheApplicationsServices()
    {
        var services = CreateServices(out var jwt);
        services.AddKeyedSingleton("issuer", "https://issuer.example");
        string? issuer = null;
        services
            .AddAuthentication()
            .AddDPoPAuthentication(jwt, Scheme, (options, serviceProvider) =>
            {
                issuer = serviceProvider.GetRequiredKeyedService<string>("issuer");
                StatePolicy(options);
            });
        await using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<IStartupValidator>().Validate();

        Assert.Equal("https://issuer.example", issuer);
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenTheActionTakesServicesAndStatesNoPolicy_FailsTheStartupValidation()
    {
        var services = CreateServices(out var jwt);
        services.AddAuthentication().AddDPoPAuthentication(jwt, Scheme, (_, _) => { });
        await using var provider = services.BuildServiceProvider();

        var exception = Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );

        Assert.Equal(5, exception.Failures.Count());
        Assert.All(exception.Failures, failure =>
            Assert.StartsWith("The DPoP authentication scheme 'Api' states no ", failure)
        );
    }

    [Fact]
    public async Task AddDPoPAuthentication_WhenTheActionTakesServicesAndNoSchemeIsNamed_RegistersTheDPoPScheme()
    {
        var services = CreateServices(out var jwt);
        services
            .AddAuthentication()
            .AddDPoPAuthentication(jwt, (options, _) => StatePolicy(options));
        await using var provider = services.BuildServiceProvider();

        var options = provider.GetRequiredService<IOptions<AuthenticationOptions>>().Value;

        var scheme = Assert.Single(options.Schemes, candidate =>
            candidate.Name == DPoPAuthenticationDefaults.AuthenticationScheme
        );
        Assert.Equal(typeof(DPoPAuthenticationHandler), scheme.HandlerType);
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheActionTakingServicesIsNull_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPAuthentication(
                jwt,
                Scheme,
                (Action<DPoPAuthenticationOptions, IServiceProvider>)null!
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheActionTakesServicesAndTheBuilderIsNull_Throws()
    {
        CreateServices(out var jwt);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            ((AuthenticationBuilder)null!).AddDPoPAuthentication(jwt, Scheme, (_, _) => { })
        );

        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheActionTakesServicesAndTheJwtLibraryIsNull_Throws()
    {
        var builder = new ServiceCollection().AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPAuthentication(null!, Scheme, (_, _) => { })
        );

        Assert.Equal("jwtLibrary", exception.ParamName);
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheActionTakesServicesAndTheSchemeIsNull_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPAuthentication(jwt, null!, (_, _) => { })
        );

        Assert.Equal("authenticationScheme", exception.ParamName);
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheActionTakesServicesAndTheSchemeIsEmpty_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentException>(() =>
            builder.AddDPoPAuthentication(jwt, string.Empty, (_, _) => { })
        );

        Assert.Equal("authenticationScheme", exception.ParamName);
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheActionTakesServicesAndNoSchemeIsNamedAndTheJwtLibraryIsNull_Throws()
    {
        var builder = new ServiceCollection().AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPAuthentication(null!, (_, _) => { })
        );

        Assert.Equal("jwtLibrary", exception.ParamName);
    }

    [Fact]
    public void AddDPoPAuthentication_WhenTheActionTakingServicesIsNullAndNoSchemeIsNamed_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPAuthentication(
                jwt,
                (Action<DPoPAuthenticationOptions, IServiceProvider>)null!
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    #endregion
}
