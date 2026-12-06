// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Secrets;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests;

/// <summary>
/// The C# samples of README.md and src/NCode.Jwt/README.md, which dotnet mdsnippets copies into them (ADR-1570).
/// </summary>
public class ReadmeSamplesTests
{
    [Fact]
    public async Task QuickStartSample_IssuesAndValidatesAToken()
    {
        var cancellationToken = CancellationToken.None;

        // begin-snippet: QuickStart
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        await using var provider = services.BuildServiceProvider();

        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        var encoder = provider.GetRequiredService<IJwtEncoder>();
        var validator = provider.GetRequiredService<IJwtValidator>();

        var key = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "hmac-1" },
            RandomNumberGenerator.GetBytes(32)
        );
        if (!algorithms.TryGetSignatureAlgorithm("HS256", out var hs256))
            throw new InvalidOperationException("HS256 is not registered.");

        var now = TimeProvider.System.GetUtcNow();
        var token = await encoder.EncodeAsync(
            new JwtEncodingParameters
            {
                SigningCredentials = new JoseSigningCredentials(key, hs256),
                Issuer = "https://issuer.example",
                Audience = "https://api.example",
                IssuedAt = now,
                NotBefore = now,
                Expires = now.AddMinutes(5),
                SubjectClaims = [new Claim("sub", "alice")],
            },
            cancellationToken
        );

        var result = await validator.ValidateAsync(
            token,
            new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
                .UseValidationKeys([key])
                .ValidateIssuer("https://issuer.example")
                .ValidateAudience("https://api.example")
                .ValidateTokenLifeTime(),
            cancellationToken
        );
        // end-snippet

        Assert.True(result.IsValid);
        var identity = await result.GetClaimsIdentityAsync(cancellationToken);
        Assert.Equal("alice", identity.FindFirst("sub")?.Value);
    }

    [Fact]
    public async Task JwtRegistrationSample_RegistersTheEncoderAndValidator()
    {
        var services = new ServiceCollection();

        // begin-snippet: JwtRegistration
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        Assert.NotNull(provider.GetRequiredService<IJwtEncoder>());
        Assert.NotNull(provider.GetRequiredService<IJwtValidator>());
    }
}
