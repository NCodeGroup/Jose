// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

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

public class ValidateIdTokensSamples
{
    private const string AccessToken = "SlAV32hkKG";
    private const string Code = "SplxlOBeZQQYbYS6WxSbIA";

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

    private static ValueTask<string> IssueIdTokenAsync(
        ServiceProvider provider,
        JoseSigningCredentials credentials,
        CancellationToken cancellationToken
    )
    {
        var hashFunction = credentials.SignatureAlgorithm.GetTokenHashFunction(
            credentials.SecretKey,
            out var hashSizeBytes
        );
        var hashBuffer = new byte[hashSizeBytes];
        var now = TimeProvider.System.GetUtcNow();
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(
                new JwtIssuanceParameters
                {
                    SigningCredentials = credentials,
                    Issuer = "https://server.example.com",
                    Audiences = ["s6BhdRkqt3"],
                    IssuedAt = now,
                    Expires = now.AddMinutes(5),
                    ExtraPayloadClaims = new Dictionary<string, object>
                    {
                        ["sub"] = "24400320",
                        ["nonce"] = "n-0S6_WzA2Mj",
                        ["auth_time"] = now.ToUnixTimeSeconds(),
                        ["at_hash"] = TokenHash.Compute(
                            hashFunction,
                            AccessToken,
                            hashBuffer
                        ),
                        ["c_hash"] = TokenHash.Compute(hashFunction, Code, hashBuffer),
                    },
                },
                cancellationToken
            );
    }

    [Fact]
    public async Task SiteIdTokenValidateSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var idToken = await IssueIdTokenAsync(
            provider,
            credentials,
            CancellationToken.None
        );
        var nonce = "n-0S6_WzA2Mj";
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteIdTokenValidate
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIdToken("https://server.example.com", "s6BhdRkqt3", options =>
            {
                options.Nonce = nonce;
                options.MaxAge = TimeSpan.FromMinutes(10);
            });

        var result = await validator.ValidateAsync(
            idToken,
            parameters,
            cancellationToken
        );
        if (!result.IsValid || result.DecodedJwt is null)
            throw new UnauthorizedAccessException(
                $"ID token refused: {result.FailureCode}"
            );

        var subject = result.DecodedJwt.Payload.GetProperty("sub").GetString();
        // end-snippet

        Assert.Equal("24400320", subject);
    }

    [Fact]
    public async Task SiteIdTokenHashesSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var idToken = await IssueIdTokenAsync(
            provider,
            credentials,
            CancellationToken.None
        );
        var (nonce, accessToken, code) = ("n-0S6_WzA2Mj", AccessToken, Code);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteIdTokenHashes
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIdToken("https://server.example.com", "s6BhdRkqt3", options =>
            {
                options.Nonce = nonce;
                options.AccessToken = accessToken;
                options.RequireAccessTokenHash = true;
                options.AuthorizationCode = code;
                options.RequireCodeHash = true;
            });

        var result = await validator.ValidateAsync(
            idToken,
            parameters,
            cancellationToken
        );
        var tokensMatchTheIdToken = result.IsValid;
        // end-snippet

        Assert.True(tokensMatchTheIdToken);
    }

    [Fact]
    public async Task SiteIdTokenRefusedSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var now = TimeProvider.System.GetUtcNow();
        var builder = new AccessTokenBuilder(
            credentials,
            issuer: "https://server.example.com",
            audiences: ["s6BhdRkqt3"],
            subject: "24400320",
            clientId: "s6BhdRkqt3",
            tokenId: "dbe39bf3a3ba4238",
            issuedAt: now,
            expires: now.AddMinutes(5)
        );
        var accessToken = await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), CancellationToken.None);
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIdToken("https://server.example.com", "s6BhdRkqt3");
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteIdTokenRefused
        var result = await validator.ValidateAsync(
            accessToken,
            parameters,
            cancellationToken
        );
        var refusedForItsType =
            !result.IsValid
            && result.FailureCode == JwtValidationFailureCodes.InvalidTokenType;
        // end-snippet

        Assert.True(refusedForItsType);
    }
}
