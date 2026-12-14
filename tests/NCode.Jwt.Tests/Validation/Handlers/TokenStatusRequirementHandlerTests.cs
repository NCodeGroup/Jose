// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Moq;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Replay;
using NCode.Jose.StatusLists;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1651 decisions 3, 4 and 6.
public sealed class TokenStatusRequirementHandlerTests : IDisposable
{
    private const string Issuer = "https://issuer.example";
    private const string Uri = "https://issuer.example/statuslists/1";

    private static DateTimeOffset UtcNow { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private sealed record FailingRequirement : IJwtValidationRequirement;

    private sealed class FailingHandler : JwtValidationHandler<FailingRequirement>
    {
        protected override ValueTask HandleRequirementAsync(
            JwtValidationContext context,
            FailingRequirement requirement,
            CancellationToken cancellationToken
        )
        {
            context.Fail("custom", "The custom requirement always fails.");
            return ValueTask.CompletedTask;
        }
    }

    private sealed class Fixture : IAsyncDisposable
    {
        public Fixture(
            Mock<IStatusListTokenResolver> resolver,
            IReplayCache? replayCache = null,
            bool withFailingHandler = false
        )
        {
            Resolver = resolver;
            var serviceCollection = new ServiceCollection();
            serviceCollection.AddLogging();
            serviceCollection.AddSingleton<TimeProvider>(new FakeTimeProvider(UtcNow));
            if (replayCache is not null)
                serviceCollection.AddSingleton(replayCache);
            var jwt = serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
            if (withFailingHandler)
                jwt.AddJwtValidationHandler<FailingHandler>();
            Provider = serviceCollection.BuildServiceProvider();

            Key = Provider
                .GetRequiredService<ISecretKeyFactory>()
                .CreateSymmetric(
                    new KeyMetadata { KeyId = "hmac-1" },
                    RandomNumberGenerator.GetBytes(32)
                );
            var algorithms = Provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
            Assert.True(
                algorithms.TryGetSignatureAlgorithm(
                    AlgorithmCodes.DigitalSignature.HmacSha256,
                    out var hs256
                )
            );
            Credentials = new JoseSigningCredentials(Key, hs256);
        }

        public ServiceProvider Provider { get; }

        public SecretKey Key { get; }

        public JoseSigningCredentials Credentials { get; }

        public Mock<IStatusListTokenResolver> Resolver { get; }

        public JwtValidationParameters CreateListParameters() =>
            new JwtValidationParameters
            {
                ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
            }
                .UseValidationKeys([Key])
                .ValidateStatusListToken(Issuer);

        public JwtValidationParameters CreateParameters() =>
            new JwtValidationParameters
            {
                ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
            }.UseValidationKeys([Key]);

        public async ValueTask<string> EncodeListTokenAsync(
            TokenStatusList list,
            string uri,
            CancellationToken cancellationToken
        )
        {
            var builder = new StatusListTokenBuilder(
                Credentials,
                Issuer,
                uri,
                list,
                UtcNow.AddDays(1)
            )
            {
                IssuedAt = UtcNow,
            };
            return await Provider
                .GetRequiredService<IJwtEncoder>()
                .EncodeAsync(builder.Build(), cancellationToken);
        }

        public async ValueTask<string> EncodeReferencedTokenAsync(
            IReadOnlyDictionary<string, object> claims,
            CancellationToken cancellationToken
        )
        {
            var encodingParameters = new JwtEncodingParameters
            {
                SigningCredentials = Credentials,
                Issuer = Issuer,
                IssuedAt = UtcNow,
                Expires = UtcNow.AddMinutes(5),
                ExtraPayloadClaims = claims,
            };
            return await Provider
                .GetRequiredService<IJwtEncoder>()
                .EncodeAsync(encodingParameters, cancellationToken);
        }

        public void SetupAnswer(string listToken) =>
            Resolver
                .Setup(x =>
                    x.ResolveAsync(Uri, StatusListToken.JwtMediaType, It.IsAny<CancellationToken>())
                )
                .ReturnsAsync(new ReadOnlyMemory<byte>(SecureEncoding.UTF8.GetBytes(listToken)))
                .Verifiable();

        public void VerifyNeverResolved() =>
            Resolver.Verify(
                x =>
                    x.ResolveAsync(
                        It.IsAny<string>(),
                        It.IsAny<string>(),
                        It.IsAny<CancellationToken>()
                    ),
                Times.Never
            );

        public ValueTask<JwtValidationResult> ValidateAsync(
            string token,
            JwtValidationParameters parameters,
            CancellationToken cancellationToken
        ) =>
            Provider
                .GetRequiredService<IJwtValidator>()
                .ValidateAsync(token, parameters, cancellationToken);

        public ValueTask DisposeAsync() => Provider.DisposeAsync();
    }

    private static TokenStatusList CreateList()
    {
        var list = new TokenStatusList(2, 4);
        for (byte status = 0; status < 4; status++)
        {
            list.SetStatus(status, status);
        }

        return list;
    }

    private static Dictionary<string, object> CreateClaims(long index) =>
        new(StringComparer.Ordinal)
        {
            [JoseClaimNames.Payload.Status] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                [StatusListMemberNames.StatusList] = new Dictionary<string, object>(
                    StringComparer.Ordinal
                )
                {
                    [StatusListMemberNames.Idx] = index,
                    [StatusListMemberNames.Uri] = Uri,
                },
            },
        };

    private static Dictionary<string, object> WithReference(Dictionary<string, object> members) =>
        new(StringComparer.Ordinal)
        {
            [JoseClaimNames.Payload.Status] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                [StatusListMemberNames.StatusList] = members,
            },
        };

    private static JwtValidationParameters CreateStatusParameters(Fixture fixture) =>
        fixture
            .CreateParameters()
            .ValidateTokenLifeTime()
            .ValidateTokenStatus(fixture.Resolver.Object, fixture.CreateListParameters());

    public static TheoryData<Dictionary<string, object>> InvalidReferences =>
        new()
        {
            new Dictionary<string, object>(StringComparer.Ordinal),
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                [JoseClaimNames.Payload.Status] = "active",
            },
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                [JoseClaimNames.Payload.Status] = new Dictionary<string, object>(
                    StringComparer.Ordinal
                ),
            },
            WithReference(
                new Dictionary<string, object>
                {
                    [StatusListMemberNames.Idx] = -1L,
                    [StatusListMemberNames.Uri] = Uri,
                }
            ),
            WithReference(
                new Dictionary<string, object>
                {
                    [StatusListMemberNames.Idx] = 1.5,
                    [StatusListMemberNames.Uri] = Uri,
                }
            ),
            WithReference(
                new Dictionary<string, object>
                {
                    [StatusListMemberNames.Idx] = "1",
                    [StatusListMemberNames.Uri] = Uri,
                }
            ),
            WithReference(new Dictionary<string, object> { [StatusListMemberNames.Uri] = Uri }),
            WithReference(new Dictionary<string, object> { [StatusListMemberNames.Idx] = 1L }),
            WithReference(
                new Dictionary<string, object>
                {
                    [StatusListMemberNames.Idx] = 1L,
                    [StatusListMemberNames.Uri] = "",
                }
            ),
            WithReference(
                new Dictionary<string, object>
                {
                    [StatusListMemberNames.Idx] = 1L,
                    [StatusListMemberNames.Uri] = 5L,
                }
            ),
        };

    private MockRepository MockRepository { get; } = new(MockBehavior.Strict);

    public void Dispose() => MockRepository.Verify();

    private Fixture CreateFixture(
        IReplayCache? replayCache = null,
        bool withFailingHandler = false
    ) => new(MockRepository.Create<IStatusListTokenResolver>(), replayCache, withFailingHandler);

    private async ValueTask<JwtValidationResult> ValidateIndexAsync(
        long index,
        IReadOnlyCollection<byte>? acceptedStatuses,
        CancellationToken cancellationToken
    )
    {
        await using var fixture = CreateFixture();
        var listToken = await fixture.EncodeListTokenAsync(CreateList(), Uri, cancellationToken);
        fixture.SetupAnswer(listToken);
        var token = await fixture.EncodeReferencedTokenAsync(
            CreateClaims(index),
            cancellationToken
        );
        byte[] defaultStatuses = [TokenStatuses.Valid];
        var requirement = new TokenStatusRequirement(
            fixture.Resolver.Object,
            fixture.CreateListParameters()
        )
        {
            AcceptedStatuses = acceptedStatuses ?? defaultStatuses,
        };
        var parameters = fixture
            .CreateParameters()
            .ValidateTokenLifeTime()
            .AddRequirement(requirement);

        return await fixture.ValidateAsync(token, parameters, cancellationToken);
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenTheStatusIsValid_Succeeds()
    {
        var result = await ValidateIndexAsync(0, null, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheStatusIsInvalid_FailsWithTokenRevoked()
    {
        var result = await ValidateIndexAsync(1, null, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.TokenRevoked, result.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheStatusIsSuspended_FailsWithTokenSuspended()
    {
        var result = await ValidateIndexAsync(2, null, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.TokenSuspended, result.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheStatusIsAnotherValue_FailsWithTokenStatusRefused()
    {
        var result = await ValidateIndexAsync(3, null, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.TokenStatusRefused, result.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheStatusIsSuspendedAndAccepted_Succeeds()
    {
        byte[] accepted = [TokenStatuses.Valid, TokenStatuses.Suspended];

        var result = await ValidateIndexAsync(2, accepted, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheIndexIsPastTheList_FailsWithStatusIndexOutOfRange()
    {
        var result = await ValidateIndexAsync(99, null, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.StatusIndexOutOfRange, result.FailureCode);
    }

    [Theory]
    [InlineData("1.0")]
    [InlineData("1e0")]
    public async Task HandleRequirementAsync_WhenTheIndexIsAWholeNumberInAnotherForm_ReadsItsStatus(
        string json
    )
    {
        await using var fixture = CreateFixture();
        var listToken = await fixture.EncodeListTokenAsync(
            CreateList(),
            Uri,
            CancellationToken.None
        );
        fixture.SetupAnswer(listToken);
        var claims = WithReference(
            new Dictionary<string, object>
            {
                [StatusListMemberNames.Idx] = JsonElement.Parse(json),
                [StatusListMemberNames.Uri] = Uri,
            }
        );
        var token = await fixture.EncodeReferencedTokenAsync(claims, CancellationToken.None);

        var result = await fixture.ValidateAsync(
            token,
            CreateStatusParameters(fixture),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.TokenRevoked, result.FailureCode);
    }

    [Theory]
    [MemberData(nameof(InvalidReferences))]
    public async Task HandleRequirementAsync_WhenTheReferenceIsInvalid_FailsWithInvalidStatusReference(
        Dictionary<string, object> claims
    )
    {
        await using var fixture = CreateFixture();
        var token = await fixture.EncodeReferencedTokenAsync(claims, CancellationToken.None);

        var result = await fixture.ValidateAsync(
            token,
            CreateStatusParameters(fixture),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidStatusReference, result.FailureCode);
        fixture.VerifyNeverResolved();
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheResolverThrows_FailsWithStatusListUnavailable()
    {
        await using var fixture = CreateFixture();
        var thrown = new InvalidOperationException("The resolver is down.");
        fixture
            .Resolver.Setup(x =>
                x.ResolveAsync(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(thrown)
            .Verifiable();
        var token = await fixture.EncodeReferencedTokenAsync(
            CreateClaims(0),
            CancellationToken.None
        );

        var result = await fixture.ValidateAsync(
            token,
            CreateStatusParameters(fixture),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.StatusListUnavailable, result.FailureCode);
        var exception = Assert.IsType<JwtValidationException>(result.Exception);
        Assert.Same(thrown, exception.InnerException);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheResolverAnswersNothing_FailsWithStatusListUnavailable()
    {
        await using var fixture = CreateFixture();
        fixture
            .Resolver.Setup(x =>
                x.ResolveAsync(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(ReadOnlyMemory<byte>.Empty)
            .Verifiable();
        var token = await fixture.EncodeReferencedTokenAsync(
            CreateClaims(0),
            CancellationToken.None
        );

        var result = await fixture.ValidateAsync(
            token,
            CreateStatusParameters(fixture),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.StatusListUnavailable, result.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheListTokenIsForAnotherUri_FailsWithStatusListRejected()
    {
        await using var fixture = CreateFixture();
        var listToken = await fixture.EncodeListTokenAsync(
            CreateList(),
            "https://issuer.example/statuslists/2",
            CancellationToken.None
        );
        fixture.SetupAnswer(listToken);
        var token = await fixture.EncodeReferencedTokenAsync(
            CreateClaims(0),
            CancellationToken.None
        );

        var result = await fixture.ValidateAsync(
            token,
            CreateStatusParameters(fixture),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.StatusListRejected, result.FailureCode);
        var exception = Assert.IsType<JwtValidationException>(result.Exception);
        var inner = Assert.IsType<StatusListException>(exception.InnerException);
        Assert.Equal(JwtValidationFailureCodes.InvalidSubject, inner.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheAnswerIsNotUtf8_FailsWithStatusListRejected()
    {
        await using var fixture = CreateFixture();
        byte[] answer = [0xFF, 0xFE];
        fixture
            .Resolver.Setup(x =>
                x.ResolveAsync(Uri, StatusListToken.JwtMediaType, It.IsAny<CancellationToken>())
            )
            .ReturnsAsync(new ReadOnlyMemory<byte>(answer))
            .Verifiable();
        var token = await fixture.EncodeReferencedTokenAsync(
            CreateClaims(0),
            CancellationToken.None
        );

        var result = await fixture.ValidateAsync(
            token,
            CreateStatusParameters(fixture),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.StatusListRejected, result.FailureCode);
        var exception = Assert.IsType<JwtValidationException>(result.Exception);
        Assert.IsType<DecoderFallbackException>(exception.InnerException);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTokenIsOfAnotherIssuer_FailsWithInvalidIssuerAndFetchesNoList()
    {
        await using var fixture = CreateFixture();
        var token = await fixture.EncodeReferencedTokenAsync(
            CreateClaims(0),
            CancellationToken.None
        );
        var parameters = fixture
            .CreateParameters()
            .ValidateIssuer("https://other.example")
            .ValidateTokenLifeTime()
            .ValidateTokenStatus(fixture.Resolver.Object, fixture.CreateListParameters());

        var result = await fixture.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
        fixture.VerifyNeverResolved();
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenACustomRequirementFails_FailsWithItsCodeAndFetchesNoList()
    {
        await using var fixture = CreateFixture(withFailingHandler: true);
        var token = await fixture.EncodeReferencedTokenAsync(
            CreateClaims(0),
            CancellationToken.None
        );
        var parameters = CreateStatusParameters(fixture).AddRequirement(new FailingRequirement());

        var result = await fixture.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.Equal("custom", result.FailureCode);
        fixture.VerifyNeverResolved();
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheTokenIsRevokedAndChecksReplay_FailsWithTokenRevokedAndTakesNoEntry()
    {
        var replayCache = MockRepository.Create<IReplayCache>();
        await using var fixture = CreateFixture(replayCache.Object);
        var listToken = await fixture.EncodeListTokenAsync(
            CreateList(),
            Uri,
            CancellationToken.None
        );
        fixture.SetupAnswer(listToken);
        var claims = CreateClaims(1);
        claims[JoseClaimNames.Payload.Jti] = "token-1";
        var token = await fixture.EncodeReferencedTokenAsync(claims, CancellationToken.None);
        var parameters = CreateStatusParameters(fixture).ValidateTokenReplay();

        var result = await fixture.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.TokenRevoked, result.FailureCode);
        replayCache.Verify(
            x =>
                x.TryAddAsync(
                    It.IsAny<string>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()
                ),
            Times.Never
        );
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenTheResolverIsCanceledByTheCaller_ReportsTheCancellation()
    {
        await using var fixture = CreateFixture();
        using var cancellationTokenSource = new CancellationTokenSource();
        fixture
            .Resolver.Setup(x =>
                x.ResolveAsync(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(() =>
            {
                cancellationTokenSource.Cancel();
                return ValueTask.FromCanceled<ReadOnlyMemory<byte>>(cancellationTokenSource.Token);
            })
            .Verifiable();
        var token = await fixture.EncodeReferencedTokenAsync(
            CreateClaims(0),
            CancellationToken.None
        );

        var result = await fixture.ValidateAsync(
            token,
            CreateStatusParameters(fixture),
            cancellationTokenSource.Token
        );

        Assert.IsAssignableFrom<OperationCanceledException>(result.Exception);
    }

    #endregion
}
