// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jwt;
using NCode.Jwt.AspNetCore;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class AuthenticateDPoPBoundTokensSamples
{
    private static SecretKey CreateKey(IServiceProvider services) =>
        services
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(32)
            );

    [Fact]
    public async Task SiteDPoPServicesSample_Runs()
    {
        var issuerKeys = new List<SecretKey>();
        var builder = WebApplication.CreateSlimBuilder();

        // begin-snippet: SiteDPoPServices
        var jwt = builder.Services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        builder
            .Services.AddAuthentication(DPoPAuthenticationDefaults.AuthenticationScheme)
            .AddDPoPAuthentication(jwt, options =>
            {
                options.ProofAlgorithms = ["ES256", "PS256"];
                options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
                options
                    .ValidationParameters.UseValidationKeys(issuerKeys)
                    .ValidateIssuer("https://issuer.example")
                    .ValidateAudience("https://api.example")
                    .ValidateTokenLifeTime();
            })
            .AddJwtAuthentication(jwt, options =>
            {
                options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
                options
                    .ValidationParameters.UseValidationKeys(issuerKeys)
                    .ValidateIssuer("https://issuer.example")
                    .ValidateAudience("https://api.example")
                    .ValidateTokenLifeTime();
            });
        builder.Services.AddAuthorization();
        // end-snippet

        await using var app = builder.Build();
        issuerKeys.Add(CreateKey(app.Services));

        app.Services.GetRequiredService<IStartupValidator>().Validate();
        var schemes = app.Services.GetRequiredService<IAuthenticationSchemeProvider>();
        var dpopScheme = await schemes.GetSchemeAsync(
            DPoPAuthenticationDefaults.AuthenticationScheme
        );
        var bearerScheme = await schemes.GetSchemeAsync(
            JwtAuthenticationDefaults.AuthenticationScheme
        );

        Assert.NotNull(dpopScheme);
        Assert.NotNull(bearerScheme);
    }
}
