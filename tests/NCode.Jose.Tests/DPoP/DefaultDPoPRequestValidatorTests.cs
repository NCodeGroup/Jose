// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.DPoP;
using NCode.Jose.Replay;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.DPoP;

// See ADR-1627, ADR-1630 and ADR-1631.
public class DefaultDPoPRequestValidatorTests : BaseTests
{
    private const string HttpMethod = "POST";
    private const string HttpUri = "https://rs.test/orders";

    private static DateTimeOffset StartTime { get; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static TimeSpan Lifetime { get; } = TimeSpan.FromSeconds(60);

    private FakeTimeProvider TimeProvider { get; } = new(StartTime);
    private ServiceProvider ServiceProvider { get; }
    private IAlgorithmCollection AlgorithmCollection { get; }
    private IDPoPProofService ProofService { get; }
    private MemoryDPoPNonceService NonceService { get; }
    private MemoryReplayCache ReplayCache { get; }

    public DefaultDPoPRequestValidatorTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton<TimeProvider>(TimeProvider);
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();

        AlgorithmCollection = ServiceProvider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        ProofService = ServiceProvider.GetRequiredService<IDPoPProofService>();
        NonceService = new MemoryDPoPNonceService(
            TimeProvider,
            Options.Create(new DPoPNonceOptions())
        );
        ReplayCache = new MemoryReplayCache(
            TimeProvider,
            Options.Create(new MemoryReplayCacheOptions())
        );
    }

    protected override async ValueTask DisposeAsyncCore()
    {
        await ServiceProvider.DisposeAsync();
        await base.DisposeAsyncCore();
    }

    #region Scaffolding

    private DefaultDPoPRequestValidator CreateValidator(
        IDPoPNonceService? nonceService = null,
        IReplayCache? replayCache = null
    ) => new(ProofService, nonceService ?? NonceService, replayCache ?? ReplayCache);

    private JoseSigningCredentials CreateCredentials()
    {
        Assert.True(AlgorithmCollection.TryGetSignatureAlgorithm("ES256", out var algorithm));
        var secretKey = SecretKeyFactory.CreateEcc(
            new KeyMetadata { KeyId = "dpop" },
            ECDsa.Create(ECCurve.NamedCurves.nistP256)
        );
        return new JoseSigningCredentials(secretKey, algorithm);
    }

    private ValueTask<string> CreateProofAsync(
        JoseSigningCredentials credentials,
        DPoPProofTestOptions options,
        CancellationToken cancellationToken
    ) =>
        ProofService.CreateProofAsync(
            new DPoPProofCreationParameters
            {
                SigningCredentials = credentials,
                HttpMethod = HttpMethod,
                HttpUri = HttpUri,
                AccessToken = options.AccessToken,
                Nonce = options.Nonce,
            },
            cancellationToken
        );

    private static DPoPRequestValidationParameters CreateParameters(
        string? accessToken = null,
        bool requireNonce = false,
        string? expectedJwkThumbprint = null,
        TimeSpan? lifetime = null,
        string? partition = null
    ) =>
        new()
        {
            Proof = new DPoPProofValidationParameters
            {
                HttpMethod = HttpMethod,
                HttpUri = HttpUri,
                AllowedAlgorithms = ["ES256"],
                Lifetime = lifetime ?? Lifetime,
                AccessToken = accessToken,
            },
            RequireNonce = requireNonce,
            ExpectedJwkThumbprint = expectedJwkThumbprint,
            Partition = partition,
        };

    private async ValueTask<string> GetThumbprintAsync(
        JoseSigningCredentials credentials,
        CancellationToken cancellationToken
    )
    {
        var proofJwt = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions(),
            cancellationToken
        );
        var validation = ProofService.ValidateProof(proofJwt, CreateParameters().Proof);

        Assert.True(validation.IsValid, validation.FailureReason);
        var result = validation.Proof;
        return result.JwkThumbprint;
    }

    #endregion

    #region ValidateAsync Tests

    [Fact]
    public async Task ValidateAsync_WhenTheProofIsValid_ReturnsItWithoutANonce()
    {
        var validator = CreateValidator();
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        Assert.False(string.IsNullOrEmpty(result.Proof.Jti));
        Assert.Null(result.Nonce);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheProofIsInvalid_FailsWithInvalidDPoPProofAndChecksNothingElse()
    {
        var nonceService = CreateStrictMock<IDPoPNonceService>();
        var replayCache = CreateStrictMock<IReplayCache>();
        var validator = CreateValidator(nonceService.Object, replayCache.Object);

        var result = await validator.ValidateAsync(
            "not-a-proof",
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.InvalidProof, result.FailureCode);
        Assert.Contains("compact JWS", result.FailureReason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheProofLifetimeIsNegative_ThrowsBeforeTheProofService()
    {
        // A strict mock with no setup fails any call, so the exception shows the lifetime is checked first.
        var proofService = CreateStrictMock<IDPoPProofService>();
        var validator = new DefaultDPoPRequestValidator(
            proofService.Object,
            NonceService,
            ReplayCache
        );
        var parameters = CreateParameters(lifetime: TimeSpan.FromTicks(-1));

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await validator.ValidateAsync("not-a-proof", parameters, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith("The DPoP proof lifetime must not be negative.", exception.Message);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheProofLifetimeIsZeroAndTheProofIsOfNow_Succeeds()
    {
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );
        var validator = CreateValidator();

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(lifetime: TimeSpan.Zero),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Theory]
    [InlineData("proofJwt")]
    [InlineData("parameters")]
    public async Task ValidateAsync_WhenAnArgumentIsNull_ThrowsNamingIt(string paramName)
    {
        var proofJwt = paramName == "proofJwt" ? null : "not-a-proof";
        var parameters = paramName == "parameters" ? null : CreateParameters();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await CreateValidator().ValidateAsync(proofJwt!, parameters!, CancellationToken.None)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public async Task ValidateAsync_WhenANonceIsRequiredAndMissing_FailsWithUseDPoPNonceAndTheCurrentNonce()
    {
        var validator = CreateValidator();
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.UseNonce, result.FailureCode);
        var current = await NonceService.IssueNonceAsync(CancellationToken.None);
        Assert.Equal(current, result.Nonce);
    }

    [Fact]
    public async Task ValidateAsync_WhenANonceIsRequiredAndUnknown_FailsWithUseDPoPNonce()
    {
        var validator = CreateValidator();
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions { Nonce = "stale-nonce" },
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.UseNonce, result.FailureCode);
        Assert.False(string.IsNullOrEmpty(result.Nonce));
    }

    [Fact]
    public async Task ValidateAsync_WhenTheNextProofCarriesTheNonceItWasGiven_Succeeds()
    {
        var validator = CreateValidator();
        var credentials = CreateCredentials();
        var firstProofJwt = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions(),
            CancellationToken.None
        );
        var first = await validator.ValidateAsync(
            firstProofJwt,
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );
        var secondProofJwt = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions { Nonce = first.Nonce },
            CancellationToken.None
        );

        var second = await validator.ValidateAsync(
            secondProofJwt,
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );

        Assert.True(second.IsValid);
        Assert.Null(second.Nonce);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheNonceIsAnotherPartitions_FailsWithUseDPoPNonce()
    {
        var validator = CreateValidator();
        var nonce = await NonceService.IssueNonceAsync("tenant-a", CancellationToken.None);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions { Nonce = nonce },
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(requireNonce: true, partition: "tenant-b"),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.UseNonce, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheNonceIsThePartitions_Succeeds()
    {
        var validator = CreateValidator();
        var nonce = await NonceService.IssueNonceAsync("tenant-a", CancellationToken.None);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions { Nonce = nonce },
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(requireNonce: true, partition: "tenant-a"),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task ValidateAsync_WhenTwoPartitionsSeeOneProof_AcceptsItInEachAndRefusesItsReplayWithinOne()
    {
        var validator = CreateValidator();
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var first = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(partition: "tenant-a"),
            CancellationToken.None
        );
        var second = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(partition: "tenant-b"),
            CancellationToken.None
        );
        var replayed = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(partition: "tenant-a"),
            CancellationToken.None
        );

        Assert.True(first.IsValid, first.FailureReason);
        Assert.True(second.IsValid, second.FailureReason);
        Assert.False(replayed.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.ProofReplayed, replayed.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenThePreviousNonceIsAccepted_ReturnsTheCurrentNonce()
    {
        var validator = CreateValidator();
        var previous = await NonceService.IssueNonceAsync(CancellationToken.None);
        TimeProvider.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions { Nonce = previous },
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        var current = await NonceService.IssueNonceAsync(CancellationToken.None);
        Assert.NotEqual(previous, current);
        Assert.Equal(current, result.Nonce);
    }

    [Fact]
    public async Task ValidateAsync_WhenNoNonceIsRequired_DoesNotCheckTheProofsNonce()
    {
        var nonceService = CreateStrictMock<IDPoPNonceService>();
        var validator = CreateValidator(nonceService.Object);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions { Nonce = "unknown-nonce" },
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        Assert.Null(result.Nonce);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheNonceServiceThrows_FailsWithNonceServiceUnavailable()
    {
        var exception = new InvalidOperationException("The nonce store is down.");
        var nonceService = CreateStrictMock<IDPoPNonceService>();
        nonceService
            .Setup(x => x.ValidateNonceAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(exception)
            .Verifiable();
        var validator = CreateValidator(nonceService.Object);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.NonceServiceUnavailable, result.FailureCode);
        Assert.Same(exception, result.Exception);
        Assert.Null(result.Nonce);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheNonceServiceIsCancelledByItsCaller_Throws()
    {
        using var cancellationTokenSource = new CancellationTokenSource();
        await cancellationTokenSource.CancelAsync();
        var cancellationToken = cancellationTokenSource.Token;
        var nonceService = CreateStrictMock<IDPoPNonceService>();
        nonceService
            .Setup(x => x.ValidateNonceAsync(It.IsAny<string?>(), cancellationToken))
            .ThrowsAsync(new OperationCanceledException(cancellationToken))
            .Verifiable();
        var validator = CreateValidator(nonceService.Object);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await validator.ValidateAsync(
                proofJwt,
                CreateParameters(requireNonce: true),
                cancellationToken
            )
        );
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTokenIsBoundToTheProofsKey_Succeeds()
    {
        var validator = CreateValidator();
        var credentials = CreateCredentials();
        var thumbprint = await GetThumbprintAsync(credentials, CancellationToken.None);
        var proofJwt = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions { AccessToken = "at-1" },
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(accessToken: "at-1", expectedJwkThumbprint: thumbprint),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTokenIsBoundToAnotherKey_FailsWithBindingMismatch()
    {
        var validator = CreateValidator();
        var otherThumbprint = await GetThumbprintAsync(CreateCredentials(), CancellationToken.None);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions { AccessToken = "at-1" },
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(accessToken: "at-1", expectedJwkThumbprint: otherThumbprint),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.BindingMismatch, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTokenIsBoundToNoKey_FailsWithBindingMismatch()
    {
        var validator = CreateValidator();
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions { AccessToken = "at-1" },
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(accessToken: "at-1", expectedJwkThumbprint: null),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.BindingMismatch, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheThumbprintDiffersInCase_FailsWithBindingMismatch()
    {
        var validator = CreateValidator();
        var credentials = CreateCredentials();
        var thumbprint = await GetThumbprintAsync(credentials, CancellationToken.None);
        var upperThumbprint = thumbprint.ToUpperInvariant();
        Assert.NotEqual(thumbprint, upperThumbprint);
        var proofJwt = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(expectedJwkThumbprint: upperThumbprint),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.BindingMismatch, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenNoTokenAndTheThumbprintMatches_Succeeds()
    {
        var validator = CreateValidator();
        var credentials = CreateCredentials();
        var thumbprint = await GetThumbprintAsync(credentials, CancellationToken.None);
        var proofJwt = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(expectedJwkThumbprint: thumbprint),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task ValidateAsync_WhenNoTokenAndTheThumbprintDiffers_FailsWithBindingMismatch()
    {
        var validator = CreateValidator();
        var otherThumbprint = await GetThumbprintAsync(CreateCredentials(), CancellationToken.None);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(expectedJwkThumbprint: otherThumbprint),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.BindingMismatch, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheAthDoesNotMatchTheToken_FailsWithInvalidDPoPProof()
    {
        var validator = CreateValidator();
        var credentials = CreateCredentials();
        var thumbprint = await GetThumbprintAsync(credentials, CancellationToken.None);
        var proofJwt = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions { AccessToken = "at-1" },
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(accessToken: "at-2", expectedJwkThumbprint: thumbprint),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.InvalidProof, result.FailureCode);
        Assert.Contains("'ath'", result.FailureReason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheBindingFailsAfterThePreviousNonce_ReturnsTheCurrentNonce()
    {
        var validator = CreateValidator();
        var previous = await NonceService.IssueNonceAsync(CancellationToken.None);
        TimeProvider.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions { AccessToken = "at-1", Nonce = previous },
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(accessToken: "at-1", requireNonce: true),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.BindingMismatch, result.FailureCode);
        var current = await NonceService.IssueNonceAsync(CancellationToken.None);
        Assert.NotEqual(previous, current);
        Assert.Equal(current, result.Nonce);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheProofIsUsedTwice_FailsTheSecondUseWithDPoPProofReplayed()
    {
        var validator = CreateValidator();
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var first = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(),
            CancellationToken.None
        );
        var second = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(),
            CancellationToken.None
        );

        Assert.True(first.IsValid);
        Assert.False(second.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.ProofReplayed, second.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WhenAnotherCheckRefusesTheProof_RecordsNoReplayEntry()
    {
        var validator = CreateValidator();
        var otherThumbprint = await GetThumbprintAsync(CreateCredentials(), CancellationToken.None);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var refused = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(expectedJwkThumbprint: otherThumbprint),
            CancellationToken.None
        );
        var accepted = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(),
            CancellationToken.None
        );

        Assert.False(refused.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.BindingMismatch, refused.FailureCode);
        Assert.True(accepted.IsValid);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateAsync_WhenTheProofIsAccepted_KeepsItsKeyUntilItsLastAcceptedInstant(
        bool isMaxLifetime
    )
    {
        string? capturedKey = null;
        DateTimeOffset capturedExpiresAt = default;
        var replayCache = CreateStrictMock<IReplayCache>();
        replayCache
            .Setup(x =>
                x.TryAddAsync(
                    It.IsAny<string>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback<string, DateTimeOffset, CancellationToken>(
                (key, expiresAt, _) =>
                {
                    capturedKey = key;
                    capturedExpiresAt = expiresAt;
                }
            )
            .ReturnsAsync(true)
            .Verifiable();
        var validator = CreateValidator(replayCache: replayCache.Object);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(lifetime: isMaxLifetime ? TimeSpan.MaxValue : Lifetime),
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        Assert.Equal(
            DPoPReplayKey.Create(result.Proof.JwkThumbprint, result.Proof.Jti),
            capturedKey
        );
        Assert.Equal(
            isMaxLifetime ? DateTimeOffset.MaxValue : StartTime + Lifetime,
            capturedExpiresAt
        );
    }

    [Fact]
    public async Task ValidateAsync_WhenTheReplayCacheThrows_FailsWithReplayCacheUnavailable()
    {
        var exception = new InvalidOperationException("The replay cache is full.");
        var replayCache = CreateStrictMock<IReplayCache>();
        replayCache
            .Setup(x =>
                x.TryAddAsync(
                    It.IsAny<string>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(exception)
            .Verifiable();
        var validator = CreateValidator(replayCache: replayCache.Object);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.ReplayCacheUnavailable, result.FailureCode);
        Assert.Same(exception, result.Exception);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheReplayCacheIsCancelledByItsCaller_Throws()
    {
        using var cancellationTokenSource = new CancellationTokenSource();
        await cancellationTokenSource.CancelAsync();
        var cancellationToken = cancellationTokenSource.Token;
        var replayCache = CreateStrictMock<IReplayCache>();
        replayCache
            .Setup(x =>
                x.TryAddAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>(), cancellationToken)
            )
            .ThrowsAsync(new OperationCanceledException(cancellationToken))
            .Verifiable();
        var validator = CreateValidator(replayCache: replayCache.Object);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await validator.ValidateAsync(proofJwt, CreateParameters(), cancellationToken)
        );
    }

    [Fact]
    public async Task ValidateAsync_WhenTheNonceIsRefused_RecordsNoReplayEntry()
    {
        var validator = CreateValidator();
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var refused = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );
        var accepted = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(),
            CancellationToken.None
        );

        Assert.False(refused.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.UseNonce, refused.FailureCode);
        Assert.True(accepted.IsValid);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheProofIsReplayedAfterThePreviousNonce_ReturnsTheCurrentNonce()
    {
        var validator = CreateValidator();
        var previous = await NonceService.IssueNonceAsync(CancellationToken.None);
        TimeProvider.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions { Nonce = previous },
            CancellationToken.None
        );
        var first = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );

        var second = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );

        Assert.True(first.IsValid);
        Assert.False(second.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.ProofReplayed, second.FailureCode);
        var current = await NonceService.IssueNonceAsync(CancellationToken.None);
        Assert.NotEqual(previous, current);
        Assert.Equal(current, second.Nonce);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheReplayCacheThrowsAfterThePreviousNonce_ReturnsTheCurrentNonce()
    {
        var replayCache = CreateStrictMock<IReplayCache>();
        replayCache
            .Setup(x =>
                x.TryAddAsync(
                    It.IsAny<string>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(new InvalidOperationException("The replay cache is full."))
            .Verifiable();
        var validator = CreateValidator(replayCache: replayCache.Object);
        var previous = await NonceService.IssueNonceAsync(CancellationToken.None);
        TimeProvider.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions { Nonce = previous },
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.ReplayCacheUnavailable, result.FailureCode);
        var current = await NonceService.IssueNonceAsync(CancellationToken.None);
        Assert.NotEqual(previous, current);
        Assert.Equal(current, result.Nonce);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheNonceServiceIsCancelledOnItsOwn_FailsWithNonceServiceUnavailable()
    {
        var exception = new OperationCanceledException("The nonce store timed out.");
        var nonceService = CreateStrictMock<IDPoPNonceService>();
        nonceService
            .Setup(x => x.ValidateNonceAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(exception)
            .Verifiable();
        var validator = CreateValidator(nonceService.Object);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(requireNonce: true),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.NonceServiceUnavailable, result.FailureCode);
        Assert.Same(exception, result.Exception);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheReplayCacheIsCancelledOnItsOwn_FailsWithReplayCacheUnavailable()
    {
        var exception = new OperationCanceledException("The replay store timed out.");
        var replayCache = CreateStrictMock<IReplayCache>();
        replayCache
            .Setup(x =>
                x.TryAddAsync(
                    It.IsAny<string>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(exception)
            .Verifiable();
        var validator = CreateValidator(replayCache: replayCache.Object);
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.ReplayCacheUnavailable, result.FailureCode);
        Assert.Same(exception, result.Exception);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheExpectedThumbprintIsEmpty_FailsWithBindingMismatch()
    {
        var validator = CreateValidator();
        var proofJwt = await CreateProofAsync(
            CreateCredentials(),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = await validator.ValidateAsync(
            proofJwt,
            CreateParameters(expectedJwkThumbprint: ""),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.BindingMismatch, result.FailureCode);
    }

    #endregion
}
