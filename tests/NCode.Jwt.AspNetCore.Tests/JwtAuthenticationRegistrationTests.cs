// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose;
using NCode.Jwt.AspNetCore.Authentication;
using NCode.Jwt.Validation;
using NCode.Registration;
using NCode.Secrets;

namespace NCode.Jwt.AspNetCore.Tests;

public class JwtAuthenticationRegistrationTests
{
    private const string Scheme = "Api";

    private static void StatePolicy(JwtAuthenticationOptions options)
    {
        options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
        options.ValidationParameters.ValidateIssuer("https://issuer.example");
        options.ValidationParameters.ValidateAudience("https://api.example");
        options.ValidationParameters.ValidateTokenLifetime();
    }

    private static ServiceCollection CreateServices(out IServiceBuilder<JwtLibrary> jwt)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        jwt = services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        return services;
    }

    private static ServiceProvider BuildProvider(
        Action<JwtAuthenticationOptions> configure,
        out IServiceBuilder<JwtLibrary> jwt
    )
    {
        var services = CreateServices(out jwt);
        services.AddAuthentication().AddJwtAuthentication(jwt, Scheme, configure);
        return services.BuildServiceProvider();
    }

    #region AddJwtAuthentication Tests

    [Fact]
    public async Task AddJwtAuthentication_WhenCalled_RegistersTheSchemeWithItsHandler()
    {
        await using var provider = BuildProvider(StatePolicy, out _);

        var options = provider.GetRequiredService<IOptions<AuthenticationOptions>>().Value;

        var scheme = Assert.Single(options.Schemes, candidate => candidate.Name == Scheme);
        Assert.Equal(typeof(JwtAuthenticationHandler), scheme.HandlerType);
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenThePolicyIsStated_PassesTheStartupValidation()
    {
        await using var provider = BuildProvider(StatePolicy, out _);

        provider.GetRequiredService<IStartupValidator>().Validate();
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenNoPolicyIsStated_FailsTheStartupValidationNamingTheScheme()
    {
        await using var provider = BuildProvider(_ => { }, out _);

        var exception = Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );

        Assert.Equal(4, exception.Failures.Count());
        Assert.All(exception.Failures, failure =>
            Assert.StartsWith("The JWT authentication scheme 'Api' states no ", failure)
        );
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenTheClockSkewIsNegative_FailsTheStartupValidationNamingIt()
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
                "The JWT authentication scheme 'Api' states a ClockSkew of ",
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenASignatureAlgorithmIsNotRegistered_FailsTheStartupValidationNamingIt()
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
            "The JWT authentication scheme 'Api' states the signature algorithm 'HS265', which is not registered",
            failure
        );
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenTheMaxAgeIsNegative_FailsTheStartupValidationNamingIt()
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
            "The JWT authentication scheme 'Api' states an AuthenticationTimeRequirement whose MaxAge is ",
            failure,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenTheMaxLifetimeIsZero_FailsTheStartupValidationNamingIt()
    {
        await using var provider = BuildProvider(
            options =>
            {
                StatePolicy(options);
                options.ValidationParameters.Requirements.Add(
                    new TokenLifetimeRequirement(true, TimeSpan.Zero)
                    {
                        MaxLifetime = TimeSpan.Zero,
                    }
                );
            },
            out _
        );

        var exception = Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );

        var failure = Assert.Single(exception.Failures);
        Assert.StartsWith(
            "The JWT authentication scheme 'Api' states a TokenLifetimeRequirement whose MaxLifetime is ",
            failure,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheJwtLibraryIsNull_Throws()
    {
        var builder = new ServiceCollection().AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJwtAuthentication(null!, Scheme, StatePolicy)
        );

        Assert.Equal("jwtLibrary", exception.ParamName);
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheBuilderIsNull_Throws()
    {
        CreateServices(out var jwt);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            ((AuthenticationBuilder)null!).AddJwtAuthentication(jwt, Scheme, StatePolicy)
        );

        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheConfigureOptionsIsNull_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJwtAuthentication(jwt, Scheme, (Action<JwtAuthenticationOptions>)null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheSchemeIsNull_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJwtAuthentication(jwt, null!, StatePolicy)
        );

        Assert.Equal("authenticationScheme", exception.ParamName);
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheSchemeIsEmpty_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentException>(() =>
            builder.AddJwtAuthentication(jwt, string.Empty, StatePolicy)
        );

        Assert.Equal("authenticationScheme", exception.ParamName);
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenNoSchemeIsNamed_RegistersTheBearerScheme()
    {
        var services = CreateServices(out var jwt);
        services.AddAuthentication().AddJwtAuthentication(jwt, StatePolicy);
        await using var provider = services.BuildServiceProvider();

        var options = provider.GetRequiredService<IOptions<AuthenticationOptions>>().Value;

        var scheme = Assert.Single(options.Schemes, candidate =>
            candidate.Name == JwtAuthenticationDefaults.AuthenticationScheme
        );
        Assert.Equal(typeof(JwtAuthenticationHandler), scheme.HandlerType);
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenTwoSchemesAreAdded_RegistersOneValidator()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();
        builder.AddJwtAuthentication(jwt, Scheme, StatePolicy);
        builder.AddJwtAuthentication(jwt, "Admin", StatePolicy);
        await using var provider = services.BuildServiceProvider();

        var validators = provider
            .GetServices<IValidateOptions<JwtAuthenticationOptions>>()
            .OfType<JwtAuthenticationOptionsValidator>();

        Assert.Single(validators);
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenTwoSchemesAreAdded_ChecksTheOptionsOfEach()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();
        builder.AddJwtAuthentication(jwt, Scheme, StatePolicy);
        builder.AddJwtAuthentication(jwt, "Admin", _ => { });
        await using var provider = services.BuildServiceProvider();

        var exception = Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );

        Assert.Equal(4, exception.Failures.Count());
        Assert.All(exception.Failures, failure =>
            Assert.StartsWith("The JWT authentication scheme 'Admin' states no ", failure)
        );
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenTheActionTakesServices_PassesItTheApplicationsServices()
    {
        var services = CreateServices(out var jwt);
        services.AddKeyedSingleton("issuer", "https://issuer.example");
        string? issuer = null;
        services
            .AddAuthentication()
            .AddJwtAuthentication(jwt, Scheme, (options, serviceProvider) =>
            {
                issuer = serviceProvider.GetRequiredKeyedService<string>("issuer");
                StatePolicy(options);
            });
        await using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<IStartupValidator>().Validate();

        Assert.Equal("https://issuer.example", issuer);
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenTheActionTakesServicesAndStatesNoPolicy_FailsTheStartupValidation()
    {
        var services = CreateServices(out var jwt);
        services.AddAuthentication().AddJwtAuthentication(jwt, Scheme, (_, _) => { });
        await using var provider = services.BuildServiceProvider();

        var exception = Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );

        Assert.Equal(4, exception.Failures.Count());
        Assert.All(exception.Failures, failure =>
            Assert.StartsWith("The JWT authentication scheme 'Api' states no ", failure)
        );
    }

    [Fact]
    public async Task AddJwtAuthentication_WhenTheActionTakesServicesAndNoSchemeIsNamed_RegistersTheBearerScheme()
    {
        var services = CreateServices(out var jwt);
        services
            .AddAuthentication()
            .AddJwtAuthentication(jwt, (options, _) => StatePolicy(options));
        await using var provider = services.BuildServiceProvider();

        var options = provider.GetRequiredService<IOptions<AuthenticationOptions>>().Value;

        var scheme = Assert.Single(options.Schemes, candidate =>
            candidate.Name == JwtAuthenticationDefaults.AuthenticationScheme
        );
        Assert.Equal(typeof(JwtAuthenticationHandler), scheme.HandlerType);
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheActionTakingServicesIsNull_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJwtAuthentication(
                jwt,
                Scheme,
                (Action<JwtAuthenticationOptions, IServiceProvider>)null!
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheActionTakesServicesAndTheBuilderIsNull_Throws()
    {
        CreateServices(out var jwt);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            ((AuthenticationBuilder)null!).AddJwtAuthentication(jwt, Scheme, (_, _) => { })
        );

        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheActionTakesServicesAndTheJwtLibraryIsNull_Throws()
    {
        var builder = new ServiceCollection().AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJwtAuthentication(null!, Scheme, (_, _) => { })
        );

        Assert.Equal("jwtLibrary", exception.ParamName);
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheActionTakesServicesAndTheSchemeIsNull_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJwtAuthentication(jwt, null!, (_, _) => { })
        );

        Assert.Equal("authenticationScheme", exception.ParamName);
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheActionTakesServicesAndTheSchemeIsEmpty_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentException>(() =>
            builder.AddJwtAuthentication(jwt, string.Empty, (_, _) => { })
        );

        Assert.Equal("authenticationScheme", exception.ParamName);
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheActionTakesServicesAndNoSchemeIsNamedAndTheJwtLibraryIsNull_Throws()
    {
        var builder = new ServiceCollection().AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJwtAuthentication(null!, (_, _) => { })
        );

        Assert.Equal("jwtLibrary", exception.ParamName);
    }

    [Fact]
    public void AddJwtAuthentication_WhenTheActionTakingServicesIsNullAndNoSchemeIsNamed_Throws()
    {
        var services = CreateServices(out var jwt);
        var builder = services.AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJwtAuthentication(
                jwt,
                (Action<JwtAuthenticationOptions, IServiceProvider>)null!
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    #endregion
}
