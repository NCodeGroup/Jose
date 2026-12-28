// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class IssueAndValidateAccessTokensSamples
{
    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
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

    private static ValueTask<string> IssueAccessTokenAsync(
        ServiceProvider provider,
        JoseSigningCredentials credentials,
        CancellationToken cancellationToken
    )
    {
        var now = TimeProvider.System.GetUtcNow();
        var builder = new AccessTokenBuilder(
            credentials,
            issuer: "https://issuer.example",
            audiences: ["https://api.example"],
            subject: "alice",
            clientId: "s6BhdRkqt3",
            tokenId: "dbe39bf3a3ba4238",
            issuedAt: now,
            expires: now.AddMinutes(5)
        )
        {
            Scopes = ["openid", "orders.read"],
        };
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), cancellationToken);
    }

    private static ValueTask<string> IssueIntrospectionResponseAsync(
        ServiceProvider provider,
        JoseSigningCredentials credentials,
        CancellationToken cancellationToken
    )
    {
        var builder = new IntrospectionResponseBuilder(
            credentials,
            issuer: "https://issuer.example",
            audiences: ["https://api.example"],
            issuedAt: TimeProvider.System.GetUtcNow(),
            tokenIntrospection: new Dictionary<string, object> { ["active"] = true }
        );
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), cancellationToken);
    }

    [Fact]
    public async Task SiteAccessTokenIssueSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var (_, credentials) = CreateSigning(provider);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteAccessTokenIssue
        var now = TimeProvider.System.GetUtcNow();
        var builder = new AccessTokenBuilder(
            credentials,
            issuer: "https://issuer.example",
            audiences: ["https://api.example"],
            subject: "alice",
            clientId: "s6BhdRkqt3",
            tokenId: Guid.NewGuid().ToString("N"),
            issuedAt: now,
            expires: now.AddMinutes(5)
        )
        {
            Scopes = ["openid", "orders.read"],
            Roles = ["reader"],
        };
        var token = await jwtIssuer.IssueAsync(builder.Build(), cancellationToken);
        // end-snippet

        var parts = token.Split('.');

        Assert.Equal(3, parts.Length);
    }

    [Fact]
    public async Task SiteAccessTokenShapedSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var (_, credentials) = CreateSigning(provider);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteAccessTokenShaped
        var now = TimeProvider.System.GetUtcNow();
        var builder = new AccessTokenBuilder(
            credentials,
            issuer: "https://issuer.example",
            audiences: ["https://api.example"],
            subject: "alice",
            clientId: "s6BhdRkqt3",
            tokenId: Guid.NewGuid().ToString("N"),
            issuedAt: now,
            expires: now.AddMinutes(5)
        )
        {
            TokenType = "JWT",
            NotBefore = null,
            ExtraSignatureHeaderClaims = new Dictionary<string, object>
            {
                ["tenant"] = "contoso",
            },
            SubjectClaims =
            [
                new Claim("scope", "openid orders.read"),
                new Claim("role", "reader"),
                new Claim("role", "writer"),
            ],
        };
        var token = await jwtIssuer.IssueAsync(builder.Build(), cancellationToken);
        // end-snippet

        var parts = token.Split('.');

        Assert.Equal(3, parts.Length);
    }

    [Fact]
    public async Task SiteAccessTokenValidateSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAccessTokenAsync(
            provider,
            credentials,
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteAccessTokenValidate
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateAccessToken("https://issuer.example", "https://api.example");

        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        if (!result.IsValid || result.DecodedJwt is null)
            throw new UnauthorizedAccessException($"Token refused: {result.FailureCode}");

        var scopes = result.DecodedJwt.GetScopes();
        var canReadOrders = scopes.Contains("orders.read");
        // end-snippet

        Assert.True(canReadOrders);
    }

    [Fact]
    public async Task SiteAccessTokenRefusedSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueIntrospectionResponseAsync(
            provider,
            credentials,
            CancellationToken.None
        );
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateAccessToken("https://issuer.example", "https://api.example");
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteAccessTokenRefused
        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        var refusedForItsType =
            !result.IsValid
            && result.FailureCode == JwtValidationFailureCodes.InvalidTokenType;
        // end-snippet

        Assert.True(refusedForItsType);
    }

    [Fact]
    public async Task SiteIntrospectionResponseIssueSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var (_, credentials) = CreateSigning(provider);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteIntrospectionResponseIssue
        var builder = new IntrospectionResponseBuilder(
            credentials,
            issuer: "https://issuer.example",
            audiences: ["https://api.example"],
            issuedAt: TimeProvider.System.GetUtcNow(),
            tokenIntrospection: new Dictionary<string, object>
            {
                ["active"] = true,
                ["client_id"] = "s6BhdRkqt3",
                ["scope"] = "orders.read",
            }
        );
        var response = await jwtIssuer.IssueAsync(builder.Build(), cancellationToken);
        // end-snippet

        var parts = response.Split('.');

        Assert.Equal(3, parts.Length);
    }

    [Fact]
    public async Task SiteIntrospectionResponseValidateSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var response = await IssueIntrospectionResponseAsync(
            provider,
            credentials,
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteIntrospectionResponseValidate
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIntrospectionResponse(
                "https://issuer.example",
                "https://api.example"
            );

        var result = await validator.ValidateAsync(
            response,
            parameters,
            cancellationToken
        );
        if (!result.IsValid || result.DecodedJwt is null)
            throw new UnauthorizedAccessException(
                $"Response refused: {result.FailureCode}"
            );

        var members = result.DecodedJwt.Payload.GetProperty("token_introspection");
        var active = members.GetProperty("active").GetBoolean();
        // end-snippet

        Assert.True(active);
    }
}
