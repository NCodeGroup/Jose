// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Moq.Language.Flow;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Replay;
using NCode.Jwt.Issuance;
using NCode.Jwt.Validation;
using NCode.PropertyBag;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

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
        var parameters = new JwtIssuanceParameters
        {
            SigningCredentials = credentials,
            Issuer = issuer,
            IssuedAt = UtcNow,
            NotBefore = UtcNow,
            Expires = UtcNow.AddMinutes(5),
            SubjectClaims = claims,
        };
        return provider.GetRequiredService<IJwtIssuer>().IssueAsync(parameters, cancellationToken);
    }

    private static JwtValidationParameters CreatePolicy(SecretKey key) =>
        new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([key])
            .ValidateTokenLifetime()
            .ValidateTokenReplay();

    private static JwtValidationParameters CreatePartitionedPolicy(
        SecretKey key,
        string partition
    ) =>
        new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([key])
            .ValidateTokenLifetime()
            .ValidateTokenReplay(partition);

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

    private static async ValueTask<JwtValidationContext> HandleAsync(
        IReplayCache replayCache,
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        await using var provider = CreateProvider(replayCache: null, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);
        var joseToken = provider.GetRequiredService<IJoseSerializer>().Parse(token);
        var decodedJwt = new DecodedJwt(joseToken, JsonElement.Parse(payloadJson), key);
        var context = new JwtValidationContext(
            key,
            decodedJwt,
            [new TokenReplayRequirement()],
            new PropertyBagDictionary(),
            provider,
            new FakeTimeProvider(UtcNow)
        );
        var handler = new TokenReplayRequirementHandler(replayCache);

        await handler.HandleAsync(context, cancellationToken);

        return context;
    }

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
    public async Task HandleRequirementAsync_WhenTwoPartitionsSeeOneToken_AcceptsItInEach()
    {
        await using var provider = CreateProvider(replayCache: null, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);

        var first = await ValidateAsync(
            provider,
            token,
            CreatePartitionedPolicy(key, "tenant-a"),
            CancellationToken.None
        );
        var second = await ValidateAsync(
            provider,
            token,
            CreatePartitionedPolicy(key, "tenant-b"),
            CancellationToken.None
        );
        var replayed = await ValidateAsync(
            provider,
            token,
            CreatePartitionedPolicy(key, "tenant-a"),
            CancellationToken.None
        );

        Assert.True(first.IsValid, first.Exception?.Message);
        Assert.True(second.IsValid, second.Exception?.Message);
        Assert.False(replayed.IsValid);
        Assert.Equal(JwtValidationFailureCodes.TokenReplayed, replayed.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenAPartitionIsSet_AddsTheKeyToThatPartition()
    {
        var expectedExpiresAt = UtcNow.AddMinutes(10).AddSeconds(1);
        var replayCache = MockRepository.Create<IReplayCache>();
        replayCache
            .Setup(x =>
                x.TryAddAsync(
                    "tenant-a",
                    ExpectedKey,
                    expectedExpiresAt,
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(true)
            .Verifiable();
        await using var provider = CreateProvider(replayCache.Object, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);

        var result = await ValidateAsync(
            provider,
            token,
            CreatePartitionedPolicy(key, "tenant-a"),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public void ValidateTokenReplay_WhenThePartitionIsNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateTokenReplay(null!)
        );

        Assert.Equal("partition", exception.ParamName);
    }

    // An empty partition names the unpartitioned cache, which ValidateTokenReplay() already selects, so the
    // partitioned overload refuses it as a likely mistake (ADR-1716).
    [Fact]
    public void ValidateTokenReplay_WhenThePartitionIsEmpty_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() => parameters.ValidateTokenReplay(""));

        Assert.Equal("partition", exception.ParamName);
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
            .ValidateTokenLifetime()
            .ValidateTokenReplay();

        var result = await ValidateAsync(provider, token, policy, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData(1, 10)]
    [InlineData(10, 1)]
    public async Task HandleRequirementAsync_WhenTwoLifetimesHaveDifferentSkews_KeepsTheEntryForTheLarger(
        int firstSkewMinutes,
        int secondSkewMinutes
    )
    {
        // The token expires five minutes after UtcNow, and the larger skew is ten minutes.
        var expectedExpiresAt = UtcNow.AddMinutes(15).AddSeconds(1);
        var replayCache = MockRepository.Create<IReplayCache>();
        replayCache
            .Setup(x =>
                x.TryAddAsync(ExpectedKey, expectedExpiresAt, It.IsAny<CancellationToken>())
            )
            .ReturnsAsync(true)
            .Verifiable();
        await using var provider = CreateProvider(replayCache.Object, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);
        var firstLifetime = new TokenLifetimeRequirement(
            RequireExpirationTime: true,
            TimeSpan.FromMinutes(firstSkewMinutes)
        );
        var secondLifetime = new TokenLifetimeRequirement(
            RequireExpirationTime: true,
            TimeSpan.FromMinutes(secondSkewMinutes)
        );
        var policy = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([key])
            .AddRequirement(firstLifetime)
            .AddRequirement(secondLifetime)
            .ValidateTokenReplay();

        var result = await ValidateAsync(provider, token, policy, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheCacheThrows_FailsClosedWithReplayCacheUnavailable()
    {
        var cacheException = new InvalidOperationException("The store is down.");
        var replayCache = MockRepository.Create<IReplayCache>();
        SetupAnyAdd(replayCache).ThrowsAsync(cacheException).Verifiable();

        var result = await IssueAndValidateAsync(replayCache.Object, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.ReplayCacheUnavailable, result.FailureCode);
        Assert.Same(cacheException, result.Exception?.InnerException);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheCallerCancelsDuringTheCacheCall_ReportsNoCacheFailure()
    {
        using var cancellationSource = new CancellationTokenSource();
        var replayCache = MockRepository.Create<IReplayCache>();
        SetupAnyAdd(replayCache)
            .Returns(() =>
            {
                cancellationSource.Cancel();
                var canceled = new OperationCanceledException(cancellationSource.Token);
                return ValueTask.FromException<bool>(canceled);
            })
            .Verifiable();

        var result = await IssueAndValidateAsync(replayCache.Object, cancellationSource.Token);

        Assert.IsType<OperationCanceledException>(result.Exception);
        Assert.Equal(JwtValidationFailureCodes.InvalidToken, result.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheCacheCancelsOnItsOwn_FailsClosedWithReplayCacheUnavailable()
    {
        var replayCache = MockRepository.Create<IReplayCache>();
        SetupAnyAdd(replayCache).ThrowsAsync(new OperationCanceledException()).Verifiable();

        var result = await IssueAndValidateAsync(replayCache.Object, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.ReplayCacheUnavailable, result.FailureCode);
    }

    [Theory]
    [InlineData(null, Jti)]
    [InlineData(Issuer, null)]
    public async Task HandleRequirementAsync_WhenTheIssOrJtiIsMissing_FailsWithInvalidClaim(
        string? issuer,
        string? jti
    )
    {
        await using var provider = CreateProvider(replayCache: null, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, issuer, jti, CancellationToken.None);

        var result = await ValidateAsync(
            provider,
            token,
            CreatePolicy(key),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, result.FailureCode);
    }

    [Theory]
    [InlineData("""{"iss":"","jti":"token-1","exp":1781525100}""")]
    [InlineData("""{"iss":5,"jti":"token-1","exp":1781525100}""")]
    [InlineData("""{"iss":"https://issuer.example","jti":"","exp":1781525100}""")]
    [InlineData("""{"iss":"https://issuer.example","jti":5,"exp":1781525100}""")]
    public async Task HandleRequirementAsync_WhenTheIssOrJtiIsNotANonEmptyString_FailsWithInvalidClaim(
        string payloadJson
    )
    {
        var replayCache = MockRepository.Create<IReplayCache>();

        var context = await HandleAsync(replayCache.Object, payloadJson, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTokenHasNoExp_FailsWithInvalidLifetime()
    {
        const string payloadJson = """{"iss":"https://issuer.example","jti":"token-1"}""";
        var replayCache = MockRepository.Create<IReplayCache>();

        var context = await HandleAsync(replayCache.Object, payloadJson, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, context.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheCallerHasCancelled_ThrowsOperationCanceledException()
    {
        const string payloadJson =
            """{"iss":"https://issuer.example","jti":"token-1","exp":1781525100}""";
        var replayCache = MockRepository.Create<IReplayCache>();
        using var cancellationSource = new CancellationTokenSource();
        await cancellationSource.CancelAsync();

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await HandleAsync(replayCache.Object, payloadJson, cancellationSource.Token)
        );
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenAHandlerIsRegisteredAfterIt_IsJudgedLast()
    {
        await using var provider = CreateProvider(replayCache: null, withTenantHandler: true);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);
        var parameters = CreatePolicy(key).AddRequirement(new TenantRequirement());

        var result = await ValidateAsync(provider, token, parameters, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenAThousandPresentationsRunInParallel_AcceptsExactlyOne()
    {
        await using var provider = CreateProvider(replayCache: null, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var presentations = Enumerable
            .Range(0, 1000)
            .Select(_ =>
                Task.Run(async () =>
                {
                    await gate.Task;
                    return await ValidateAsync(
                        provider,
                        token,
                        CreatePolicy(key),
                        CancellationToken.None
                    );
                })
            )
            .ToArray();
        Assert.DoesNotContain(presentations, presentation => presentation.IsCompleted);

        gate.SetResult();
        var results = await Task.WhenAll(presentations);

        Assert.Single(results, result => result.IsValid);
        Assert.Equal(
            999,
            results.Count(result => result.FailureCode == JwtValidationFailureCodes.TokenReplayed)
        );
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenAnotherRequirementFails_TakesNoEntry()
    {
        await using var provider = CreateProvider(replayCache: null, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);

        var first = await ValidateAsync(
            provider,
            token,
            CreatePolicy(key).ValidateAudience("https://api.example"),
            CancellationToken.None
        );
        var second = await ValidateAsync(
            provider,
            token,
            CreatePolicy(key),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, first.FailureCode);
        Assert.True(second.IsValid, second.Exception?.Message);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheRequirementIsAddedTwice_AcceptsTheTokenOnce()
    {
        await using var provider = CreateProvider(replayCache: null, withTenantHandler: false);
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(provider, credentials, Issuer, Jti, CancellationToken.None);

        var first = await ValidateAsync(
            provider,
            token,
            CreatePolicy(key).ValidateTokenReplay(),
            CancellationToken.None
        );
        var second = await ValidateAsync(
            provider,
            token,
            CreatePolicy(key),
            CancellationToken.None
        );

        Assert.True(first.IsValid, first.Exception?.Message);
        Assert.Equal(JwtValidationFailureCodes.TokenReplayed, second.FailureCode);
    }

    #endregion
}
