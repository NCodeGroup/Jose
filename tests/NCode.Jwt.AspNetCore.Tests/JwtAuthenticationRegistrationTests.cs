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
        options.ValidationParameters.ValidateTokenLifeTime();
    }

    private static ServiceProvider BuildProvider(
        Action<JwtAuthenticationOptions> configure,
        out IServiceBuilder<JwtLibrary> jwt
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        jwt = services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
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
    public void AddJwtAuthentication_WhenTheJwtLibraryIsNull_Throws()
    {
        var builder = new ServiceCollection().AddAuthentication();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddJwtAuthentication(null!, Scheme, StatePolicy)
        );

        Assert.Equal("jwtLibrary", exception.ParamName);
    }

    #endregion
}
