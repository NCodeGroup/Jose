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
            new DPoPProofCreationOptions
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
        string? expectedJwkThumbprint = null
    ) =>
        new()
        {
            Proof = new DPoPProofValidationParameters
            {
                HttpMethod = HttpMethod,
                HttpUri = HttpUri,
                AllowedAlgorithms = ["ES256"],
                Lifetime = TimeSpan.FromSeconds(60),
                AccessToken = accessToken,
            },
            RequireNonce = requireNonce,
            ExpectedJwkThumbprint = expectedJwkThumbprint,
        };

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

    #endregion
}
