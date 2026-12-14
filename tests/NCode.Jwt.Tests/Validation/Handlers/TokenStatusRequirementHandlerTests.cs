// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Moq;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Validation;

// See ADR-1651 decisions 3, 4 and 6.
public sealed class TokenStatusRequirementHandlerTests
{
    private const string Issuer = "https://issuer.example";
    private const string Uri = "https://issuer.example/statuslists/1";

    private static DateTimeOffset UtcNow { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private sealed class Fixture : IAsyncDisposable
    {
        public Fixture(Action<IServiceCollection>? configureServices = null)
        {
            var serviceCollection = new ServiceCollection();
            serviceCollection.AddLogging();
            serviceCollection.AddSingleton<TimeProvider>(new FakeTimeProvider(UtcNow));
            serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
            configureServices?.Invoke(serviceCollection);
            Provider = serviceCollection.BuildServiceProvider();

            Key = Provider
                .GetRequiredService<ISecretKeyFactory>()
                .CreateSymmetric(
                    new KeyMetadata { KeyId = "hmac-1" },
                    RandomNumberGenerator.GetBytes(32)
                );
            var algorithms = Provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
            Assert.True(algorithms.TryGetSignatureAlgorithm("HS256", out var hs256));
            Credentials = new JoseSigningCredentials(Key, hs256);
        }

        public ServiceProvider Provider { get; }

        public SecretKey Key { get; }

        public JoseSigningCredentials Credentials { get; }

        public Mock<IStatusListTokenResolver> Resolver { get; } = new(MockBehavior.Strict);

        public JwtValidationParameters CreateListParameters() =>
            new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
                .UseValidationKeys([Key])
                .ValidateStatusListToken(Issuer);

        public JwtValidationParameters CreateParameters() =>
            new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }.UseValidationKeys([
                Key,
            ]);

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
                UtcNow,
                UtcNow.AddDays(1)
            );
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
                .ReturnsAsync(new ReadOnlyMemory<byte>(SecureEncoding.UTF8.GetBytes(listToken)));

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
            ["status"] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["status_list"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["idx"] = index,
                    ["uri"] = Uri,
                },
            },
        };

    private static async ValueTask<JwtValidationResult> ValidateIndexAsync(
        long index,
        IReadOnlyCollection<byte>? acceptedStatuses,
        CancellationToken cancellationToken
    )
    {
        await using var fixture = new Fixture();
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

    #endregion
}
