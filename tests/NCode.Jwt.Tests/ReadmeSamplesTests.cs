// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests;

/// <summary>
/// The C# samples of README.md and src/NCode.Jwt/README.md, which dotnet mdsnippets copies into them (ADR-1570).
/// </summary>
public class ReadmeSamplesTests
{
    [Fact]
    public async Task QuickStartSample_IssuesAndValidatesAToken()
    {
        // begin-snippet: QuickStart
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        await using var provider = services.BuildServiceProvider();

        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var validator = provider.GetRequiredService<IJwtValidator>();

        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var key = keyFactory.CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        if (!algorithms.TryGetSignatureAlgorithm("HS256", out var hs256))
            throw new InvalidOperationException("HS256 is not registered.");

        var now = TimeProvider.System.GetUtcNow();
        var token = await jwtIssuer.IssueAsync(
            new JwtIssuanceParameters
            {
                SigningCredentials = new JoseSigningCredentials(key, hs256),
                Issuer = "https://issuer.example",
                Audiences = ["https://api.example"],
                IssuedAt = now,
                NotBefore = now,
                Expires = now.AddMinutes(5),
                SubjectClaims = [new Claim("sub", "alice")],
            },
            CancellationToken.None
        );

        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateAudience("https://api.example")
            .ValidateTokenLifetime();
        var result = await validator.ValidateAsync(token, parameters, CancellationToken.None);
        // end-snippet

        Assert.True(result.IsValid);
        var identity = await result.GetClaimsIdentityAsync(CancellationToken.None);
        var subject = identity.FindFirst("sub")?.Value;
        Assert.Equal("alice", subject);
    }

    [Fact]
    public async Task JwtRegistrationSample_RegistersTheIssuerAndValidator()
    {
        var services = new ServiceCollection();

        // begin-snippet: JwtRegistration
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        // Resolving each service is the assertion: GetRequiredService throws when one
        // isn't registered.
        _ = provider.GetRequiredService<IJwtIssuer>();
        _ = provider.GetRequiredService<IJwtValidator>();
    }
}
