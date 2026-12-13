// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jwt;
using NCode.Jwt.Validation;
using NCode.Secrets;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// The C# samples of src/NCode.Jose.Discovery/README.md, which dotnet mdsnippets copies into it (ADR-1570).
/// </summary>
public class ReadmeSamplesTests
{
    [Fact]
    public async Task DiscoveryRegistrationSample_RegistersTheKeyedSource()
    {
        var services = new ServiceCollection();

        // begin-snippet: DiscoveryRegistration
        services
            .AddSecretsLibrary()
            .AddJoseLibrary()
            .AddDiscoveryLibrary()
            .AddJsonWebKeySetSource("issuer", options =>
                options.Address = "https://issuer.example/.well-known/jwks.json"
            );
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var source = provider.GetRequiredKeyedService<IJsonWebKeySetSource>("issuer");
        Assert.NotNull(source);
    }

    [Fact]
    public async Task DiscoveryValidationSample_BindsTheSourceToTheValidationParameters()
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary();
        jose.AddDiscoveryLibrary()
            .AddJsonWebKeySetSource("issuer", options =>
                options.Address = "https://issuer.example/.well-known/jwks.json"
            );
        await using var provider = services.BuildServiceProvider();

        // begin-snippet: DiscoveryValidation
        var source = provider.GetRequiredKeyedService<IJsonWebKeySetSource>("issuer");
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
            .UseJsonWebKeySetSource(source)
            .ValidateIssuer("https://issuer.example");
        // end-snippet

        Assert.NotNull(parameters.ResolveValidationKeysAsync);
    }

    [Fact]
    public async Task DiscoveryProviderSample_BindsTheIssuersSourceToTheValidationParameters()
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary();

        // begin-snippet: DiscoveryProvider
        jose.AddDiscoveryLibrary()
            .AddProviderMetadataSource("issuer", options =>
                options.Issuer = "https://issuer.example"
            );
        // end-snippet

        await using var provider = services.BuildServiceProvider();

        // begin-snippet: DiscoveryProviderValidation
        var source = provider.GetRequiredKeyedService<IProviderMetadataSource>("issuer");
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
            .UseProviderMetadataSources(source)
            .ValidateIssuer(source.Issuer);
        // end-snippet

        Assert.NotNull(parameters.ResolveValidationKeysAsync);
    }
}
