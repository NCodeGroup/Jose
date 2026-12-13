// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Moq.Language.Flow;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Replay;
using NCode.Jwt.Encoding;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Validation;

// See ADR-1629 and ADR-1630.
public sealed class TokenReplayRequirementHandlerTests : IDisposable
{
    private const string Issuer = "https://issuer.example";
    private const string Jti = "token-1";

    // "jwt:" and the base64url SHA-256 of the length-prefixed Issuer and Jti, from Python's hashlib:
    // sha256(pack('>I', 22) + b'https://issuer.example' + pack('>I', 7) + b'token-1').
    private const string ExpectedKey = "jwt:riNEs6LNn-ake4e5qY2JYAdRxruau_MVa7PBsreJPO4";

    private static DateTimeOffset UtcNow { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private MockRepository MockRepository { get; } = new(MockBehavior.Strict);

    public void Dispose() => MockRepository.Verify();

    private static ServiceProvider CreateProvider(IReplayCache? replayCache, bool withTenantHandler)
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton<TimeProvider>(new FakeTimeProvider(UtcNow));
        if (replayCache is not null)
            serviceCollection.AddSingleton(replayCache);
        var jwt = serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        if (withTenantHandler)
            jwt.AddJwtValidationHandler<TenantHandler>();
        return serviceCollection.BuildServiceProvider();
    }

    private static (SecretKey Key, JoseSigningCredentials Credentials) CreateSigning(
        ServiceProvider provider
    )
    {
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm("HS256", out var hs256));
        return (key, new JoseSigningCredentials(key, hs256));
    }

    private static ValueTask<string> IssueAsync(
        ServiceProvider provider,
        JoseSigningCredentials credentials,
        string? issuer,
        string? jti,
        CancellationToken cancellationToken
    )
    {
        Claim[] claims = jti is null ? [] : [new Claim("jti", jti)];
        var parameters = new JwtEncodingParameters
        {
            SigningCredentials = credentials,
            Issuer = issuer,
            IssuedAt = UtcNow,
            NotBefore = UtcNow,
            Expires = UtcNow.AddMinutes(5),
            SubjectClaims = claims,
        };
        return provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(parameters, cancellationToken);
    }

    private static JwtValidationParameters CreatePolicy(SecretKey key) =>
        new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([key])
            .ValidateTokenLifeTime()
            .ValidateTokenReplay();

    private static ValueTask<JwtValidationResult> ValidateAsync(
        ServiceProvider provider,
        string token,
        JwtValidationParameters parameters,
        CancellationToken cancellationToken
    ) =>
        provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, parameters, cancellationToken);

    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        IReplayCache? replayCache,
        CancellationToken cancellationToken
    )
    {
        await using var provider = CreateProvider(replayCache, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);
        return await ValidateAsync(provider, token, CreatePolicy(key), cancellationToken);
    }

    private static ISetup<IReplayCache, ValueTask<bool>> SetupAnyAdd(
        Mock<IReplayCache> replayCache
    ) =>
        replayCache.Setup(x =>
            x.TryAddAsync(
                It.IsAny<string>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()
            )
        );

    private sealed record TenantRequirement : IJwtValidationRequirement;

    private sealed class TenantHandler : JwtValidationHandler<TenantRequirement>
    {
        protected override ValueTask HandleRequirementAsync(
            JwtValidationContext context,
            TenantRequirement requirement,
            CancellationToken cancellationToken
        )
        {
            context.Succeed(requirement);
            return ValueTask.CompletedTask;
        }
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTokenIsPresentedTwice_FailsTheSecondWithTokenReplayed()
    {
        await using var provider = CreateProvider(replayCache: null, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);

        var first = await ValidateAsync(provider, token, CreatePolicy(key), CancellationToken.None);
        var second = await ValidateAsync(
            provider,
            token,
            CreatePolicy(key),
            CancellationToken.None
        );

        Assert.True(first.IsValid, first.Exception?.Message);
        Assert.False(second.IsValid);
        Assert.Equal(JwtValidationFailureCodes.TokenReplayed, second.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTokenIsValid_AddsItsHashedKeyUntilExpPlusSkewAndASecond()
    {
        // The default clock skew is five minutes, and the token expires five minutes after UtcNow.
        var expectedExpiresAt = UtcNow.AddMinutes(10).AddSeconds(1);
        var replayCache = MockRepository.Create<IReplayCache>();
        replayCache
            .Setup(x =>
                x.TryAddAsync(ExpectedKey, expectedExpiresAt, It.IsAny<CancellationToken>())
            )
            .ReturnsAsync(true)
            .Verifiable();

        var result = await IssueAndValidateAsync(replayCache.Object, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTwoIssuersSendOneJti_AcceptsBoth()
    {
        await using var provider = CreateProvider(replayCache: null, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var first = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);
        var second = await IssueAsync(
            provider,
            credentials,
            "https://other.example",
            Jti,
            CancellationToken.None
        );

        var firstResult = await ValidateAsync(
            provider,
            first,
            CreatePolicy(key),
            CancellationToken.None
        );
        var secondResult = await ValidateAsync(
            provider,
            second,
            CreatePolicy(key),
            CancellationToken.None
        );

        Assert.True(firstResult.IsValid, firstResult.Exception?.Message);
        Assert.True(secondResult.IsValid, secondResult.Exception?.Message);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClockSkewIsTheMaximum_KeepsTheEntryUntilTheLastInstant()
    {
        var replayCache = MockRepository.Create<IReplayCache>();
        replayCache
            .Setup(x =>
                x.TryAddAsync(ExpectedKey, DateTimeOffset.MaxValue, It.IsAny<CancellationToken>())
            )
            .ReturnsAsync(true)
            .Verifiable();
        await using var provider = CreateProvider(replayCache.Object, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);
        var policy = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
            ClockSkew = TimeSpan.MaxValue,
        }
            .UseValidationKeys([key])
            .ValidateTokenLifeTime()
            .ValidateTokenReplay();

        var result = await ValidateAsync(provider, token, policy, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    #endregion
}
