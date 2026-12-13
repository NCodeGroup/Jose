// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

// begin-snippet: SiteJwtTenantRequirement
public sealed record TenantRequirement(string Tenant) : IJwtValidationRequirement;

public sealed class TenantHandler : JwtValidationHandler<TenantRequirement>
{
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        TenantRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        var payload = context.DecodedJwt.Payload;
        if (
            payload.TryGetProperty("tid", out var tenant)
            && tenant.ValueKind == JsonValueKind.String
            && tenant.ValueEquals(requirement.Tenant)
        )
            context.Succeed(requirement);
        else
            context.Fail(
                JwtValidationFailureCodes.InvalidClaim,
                "The tenant doesn't match."
            );

        return ValueTask.CompletedTask;
    }
}

// end-snippet

public class IssueAndValidateAJwtSamples
{
    private static ServiceProvider CreateProvider(bool withTenantHandler = false)
    {
        var services = new ServiceCollection();
        var jwt = services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        if (withTenantHandler)
            jwt.AddJwtValidationHandler<TenantHandler>();
        return services.BuildServiceProvider();
    }

    private static (SecretKey Key, JoseSigningCredentials Credentials) CreateSigning(
        ServiceProvider provider
    )
    {
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetSignatureAlgorithm("HS256", out var hs256))
            Assert.Fail("HS256 is not registered.");
        return (key, new JoseSigningCredentials(key, hs256));
    }

    private static ValueTask<string> IssueAsync(
        ServiceProvider provider,
        JoseSigningCredentials credentials,
        string issuer,
        IEnumerable<Claim> claims,
        CancellationToken cancellationToken
    )
    {
        var now = TimeProvider.System.GetUtcNow();
        return provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(
                new JwtEncodingParameters
                {
                    SigningCredentials = credentials,
                    Issuer = issuer,
                    Audience = "https://api.example",
                    IssuedAt = now,
                    NotBefore = now,
                    Expires = now.AddMinutes(5),
                    SubjectClaims = claims,
                },
                cancellationToken
            );
    }

    private static JwtValidationParameters CreatePolicy(SecretKey key) =>
        new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateAudience("https://api.example")
            .ValidateTokenType(JoseTokenTypes.Jwt)
            .ValidateTokenLifeTime();

    [Fact]
    public async Task SiteJwtServicesSample_Runs()
    {
        // Resolving each service is the assertion: GetRequiredService throws when one
        // isn't registered.
        // begin-snippet: SiteJwtServices
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        await using var provider = services.BuildServiceProvider();

        var encoder = provider.GetRequiredService<IJwtEncoder>();
        var validator = provider.GetRequiredService<IJwtValidator>();
        // end-snippet
    }

    [Fact]
    public async Task SiteJwtIssueSample_Runs()
    {
        await using var provider = CreateProvider();
        var encoder = provider.GetRequiredService<IJwtEncoder>();
        var (_, credentials) = CreateSigning(provider);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwtIssue
        var now = TimeProvider.System.GetUtcNow();
        var token = await encoder.EncodeAsync(
            new JwtEncodingParameters
            {
                SigningCredentials = credentials,
                Issuer = "https://issuer.example",
                Audience = "https://api.example",
                IssuedAt = now,
                NotBefore = now,
                Expires = now.AddMinutes(5),
                SubjectClaims =
                [
                    new Claim("sub", "alice"),
                    new Claim("scope", "orders.read"),
                ],
            },
            cancellationToken
        );
        // end-snippet

        var parts = token.Split('.');

        Assert.Equal(3, parts.Length);
    }

    [Fact]
    public async Task SiteJwtValidateSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(
            provider,
            credentials,
            "https://issuer.example",
            [new Claim("sub", "alice")],
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwtValidate
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateAudience("https://api.example")
            .ValidateTokenType(JoseTokenTypes.Jwt)
            .ValidateTokenLifeTime();

        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        if (!result.IsValid)
            throw new UnauthorizedAccessException($"Token refused: {result.FailureCode}");

        var identity = await result.GetClaimsIdentityAsync(cancellationToken);
        var subject = identity.FindFirst("sub")?.Value;
        // end-snippet

        Assert.Equal("alice", subject);
    }

    [Fact]
    public async Task SiteJwtReplaySample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        Claim[] claims = [new Claim("sub", "alice"), new Claim("jti", "b7f3c2e1")];
        const string issuer = "https://issuer.example";
        var token = await IssueAsync(
            provider,
            credentials,
            issuer,
            claims,
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwtReplay
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateAudience("https://api.example")
            .ValidateTokenLifeTime()
            .ValidateTokenReplay();

        var first = await validator.ValidateAsync(token, parameters, cancellationToken);
        var second = await validator.ValidateAsync(token, parameters, cancellationToken);
        var refusedAsReplayed =
            first.IsValid
            && second.FailureCode == JwtValidationFailureCodes.TokenReplayed;
        // end-snippet

        Assert.True(refusedAsReplayed);
    }

    [Fact]
    public async Task SiteJwtFailureCodeSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(
            provider,
            credentials,
            "https://attacker.example",
            [new Claim("sub", "alice")],
            CancellationToken.None
        );
        var parameters = CreatePolicy(key);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwtFailureCode
        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        var refusedForIssuer =
            !result.IsValid
            && result.FailureCode == JwtValidationFailureCodes.InvalidIssuer;
        // end-snippet

        Assert.True(refusedForIssuer);
    }

    [Fact]
    public async Task SiteJwtTenantRequirementSample_Runs()
    {
        await using var provider = CreateProvider(withTenantHandler: true);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(
            provider,
            credentials,
            "https://issuer.example",
            [new Claim("sub", "alice"), new Claim("tid", "contoso")],
            CancellationToken.None
        );
        var policy = CreatePolicy(key).AddRequirement(new TenantRequirement("contoso"));

        var result = await validator.ValidateAsync(token, policy, CancellationToken.None);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTenantDiffers_FailsWithInvalidClaim()
    {
        await using var provider = CreateProvider(withTenantHandler: true);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(
            provider,
            credentials,
            "https://issuer.example",
            [new Claim("sub", "alice"), new Claim("tid", "fabrikam")],
            CancellationToken.None
        );
        var policy = CreatePolicy(key).AddRequirement(new TenantRequirement("contoso"));

        var result = await validator.ValidateAsync(token, policy, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, result.FailureCode);
    }

    [Fact]
    public async Task SiteJwtRegisterHandlerSample_Runs()
    {
        // begin-snippet: SiteJwtRegisterHandler
        var services = new ServiceCollection();
        services
            .AddSecretsLibrary()
            .AddJoseLibrary()
            .AddJwtLibrary()
            .AddJwtValidationHandler<TenantHandler>();
        // end-snippet
        await using var provider = services.BuildServiceProvider();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(
            provider,
            credentials,
            "https://issuer.example",
            [new Claim("sub", "alice"), new Claim("tid", "contoso")],
            CancellationToken.None
        );

        // begin-snippet: SiteJwtAddRequirement
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateAudience("https://api.example")
            .ValidateTokenLifeTime()
            .AddRequirement(new TenantRequirement("contoso"));
        // end-snippet

        var result = await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, parameters, CancellationToken.None);
        Assert.True(result.IsValid);
    }
}
