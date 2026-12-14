// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Profiles;

// See ADR-1650 and ADR-1651 decision 3.
public sealed class DefaultJwtStatusListTokenReaderTests
{
    private const string Issuer = "https://issuer.example";
    private const string Uri = "https://issuer.example/statuslists/1";

    private static DateTimeOffset UtcNow { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private static DateTimeOffset Expires { get; } = UtcNow.AddDays(1);

    private sealed class Fixture : IAsyncDisposable
    {
        private ServiceProvider Provider { get; }

        public FakeTimeProvider TimeProvider { get; } = new(UtcNow);

        public SecretKey Key { get; }

        public JoseSigningCredentials Credentials { get; }

        public IJwtStatusListTokenReader Reader { get; }

        public Fixture()
        {
            var serviceCollection = new ServiceCollection();
            serviceCollection.AddLogging();
            serviceCollection.AddSingleton<TimeProvider>(TimeProvider);
            serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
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
            Reader = Provider.GetRequiredService<IJwtStatusListTokenReader>();
        }

        public JwtValidationParameters CreateParameters() =>
            new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
                .UseValidationKeys([Key])
                .ValidateStatusListToken(Issuer);

        public async ValueTask<string> EncodeAsync(
            TokenStatusList list,
            TimeSpan? timeToLive,
            CancellationToken cancellationToken
        )
        {
            var builder = new StatusListTokenBuilder(
                Credentials,
                Issuer,
                Uri,
                list,
                UtcNow,
                Expires
            )
            {
                TimeToLive = timeToLive,
            };
            return await Provider
                .GetRequiredService<IJwtEncoder>()
                .EncodeAsync(builder.Build(), cancellationToken);
        }

        public ValueTask DisposeAsync() => Provider.DisposeAsync();

        public async ValueTask<string> EncodeClaimsAsync(
            object bits,
            object timeToLive,
            CancellationToken cancellationToken
        )
        {
            var lst = BinaryTextEncoding.EncodeToString(
                CreateList().Compress(),
                BinaryTextFormat.Base64UrlStrict
            );
            var claims = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["sub"] = Uri,
                ["status_list"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["bits"] = bits,
                    ["lst"] = lst,
                },
                ["ttl"] = timeToLive,
            };
            var parameters = new JwtEncodingParameters
            {
                TokenType = JoseTokenTypes.StatusListJwt,
                EnsureTokenLifetime = false,
                SigningCredentials = Credentials,
                Issuer = Issuer,
                IssuedAt = UtcNow,
                Expires = Expires,
                ExtraPayloadClaims = claims,
            };
            return await Provider
                .GetRequiredService<IJwtEncoder>()
                .EncodeAsync(parameters, cancellationToken);
        }
    }

    private static TokenStatusList CreateList()
    {
        var list = new TokenStatusList(2, 12);
        list.SetStatus(0, TokenStatuses.Invalid);
        list.SetStatus(3, TokenStatuses.Suspended);
        list.SetStatus(11, 3);
        return list;
    }

    private static async ValueTask<StatusListException> ReadFailureAsync(
        Fixture fixture,
        string token,
        string uri,
        int maxDecompressedSizeBytes,
        CancellationToken cancellationToken
    ) =>
        await Assert.ThrowsAsync<StatusListException>(async () =>
            await fixture.Reader.ReadAsync(
                token,
                uri,
                fixture.CreateParameters(),
                maxDecompressedSizeBytes,
                cancellationToken
            )
        );

    #region ReadAsync Tests

    [Theory]
    [InlineData("2.0", "6e1")]
    [InlineData("2e0", "60.0")]
    public async Task ReadAsync_WhenBitsAndTtlAreWholeNumbersInAnotherForm_ReadsThem(
        string bits,
        string ttl
    )
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeClaimsAsync(
            JsonElement.Parse(bits),
            JsonElement.Parse(ttl),
            CancellationToken.None
        );

        var statusListToken = await fixture.Reader.ReadAsync(
            token,
            Uri,
            fixture.CreateParameters(),
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(TimeSpan.FromSeconds(60), statusListToken.TimeToLive);
        Assert.Equal(2, statusListToken.StatusList.Bits);
        Assert.Equal(TokenStatuses.Invalid, statusListToken.StatusList.GetStatus(0));
    }

    [Fact]
    public async Task ReadAsync_WhenTheTtlIsPastWhatATimeSpanHolds_FailsWithInvalidClaim()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeClaimsAsync(2, 922337203686L, CancellationToken.None);

        var exception = await ReadFailureAsync(
            fixture,
            token,
            Uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenTheTokenIsValid_ReturnsItsClaimsAndStatuses()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(
            CreateList(),
            TimeSpan.FromHours(12),
            CancellationToken.None
        );

        var statusListToken = await fixture.Reader.ReadAsync(
            token,
            Uri,
            fixture.CreateParameters(),
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(Issuer, statusListToken.Issuer);
        Assert.Equal(Uri, statusListToken.Subject);
        Assert.Equal(UtcNow, statusListToken.IssuedAt);
        Assert.Equal(Expires, statusListToken.ExpiresAt);
        Assert.Equal(TimeSpan.FromHours(12), statusListToken.TimeToLive);
        Assert.Equal(12, statusListToken.StatusList.Count);
        Assert.Equal(TokenStatuses.Invalid, statusListToken.StatusList.GetStatus(0));
        Assert.Equal(TokenStatuses.Valid, statusListToken.StatusList.GetStatus(1));
        Assert.Equal(TokenStatuses.Suspended, statusListToken.StatusList.GetStatus(3));
        Assert.Equal(3, statusListToken.StatusList.GetStatus(11));
    }

    [Fact]
    public async Task ReadAsync_WhenTheTokenHasNoTtl_ReturnsNoTimeToLive()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(CreateList(), null, CancellationToken.None);

        var statusListToken = await fixture.Reader.ReadAsync(
            token,
            Uri,
            fixture.CreateParameters(),
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Null(statusListToken.TimeToLive);
    }

    [Fact]
    public async Task ReadAsync_WhenThePayloadIsChanged_FailsWithInvalidSignature()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(CreateList(), null, CancellationToken.None);
        var parts = token.Split('.');
        var payload = SecureEncoding.UTF8.GetString(
            BinaryTextEncoding.DecodeToArray(parts[1], BinaryTextFormat.Base64UrlStrict)
        );
        var changed = payload.Replace("statuslists/1", "statuslists/2", StringComparison.Ordinal);
        var changedPart = BinaryTextEncoding.EncodeToString(
            SecureEncoding.UTF8.GetBytes(changed),
            BinaryTextFormat.Base64UrlStrict
        );
        var tampered = $"{parts[0]}.{changedPart}.{parts[2]}";

        var exception = await ReadFailureAsync(
            fixture,
            tampered,
            Uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidSignature, exception.FailureCode);
        Assert.NotNull(exception.InnerException);
    }

    [Theory]
    [InlineData("https://issuer.example/statuslists/1/")]
    [InlineData("https://ISSUER.example/statuslists/1")]
    [InlineData("https://issuer.example/StatusLists/1")]
    public async Task ReadAsync_WhenTheUriDiffersFromTheSubject_FailsWithInvalidSubject(string uri)
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(CreateList(), null, CancellationToken.None);

        var exception = await ReadFailureAsync(
            fixture,
            token,
            uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidSubject, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenTheTokenHasExpired_FailsWithExpired()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(CreateList(), null, CancellationToken.None);
        fixture.TimeProvider.Advance(TimeSpan.FromDays(1) + TimeSpan.FromMinutes(10));

        var exception = await ReadFailureAsync(
            fixture,
            token,
            Uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.Expired, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenTheListExceedsTheLimit_FailsWithStatusListTooLarge()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(CreateList(), null, CancellationToken.None);

        var exception = await ReadFailureAsync(fixture, token, Uri, 1, CancellationToken.None);

        Assert.Equal(StatusListFailureCodes.StatusListTooLarge, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenTheIndexIsPastTheList_GetStatusFailsWithStatusIndexOutOfRange()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(CreateList(), null, CancellationToken.None);
        var statusListToken = await fixture.Reader.ReadAsync(
            token,
            Uri,
            fixture.CreateParameters(),
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        var exception = Assert.Throws<StatusListException>(() =>
            statusListToken.StatusList.GetStatus(statusListToken.StatusList.Count)
        );

        Assert.Equal(StatusListFailureCodes.StatusIndexOutOfRange, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenTheTokenIsNull_ThrowsArgumentNullException()
    {
        await using var fixture = new Fixture();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await fixture.Reader.ReadAsync(
                null!,
                Uri,
                fixture.CreateParameters(),
                TokenStatusList.DefaultMaxDecompressedSizeBytes,
                CancellationToken.None
            )
        );

        Assert.Equal("token", exception.ParamName);
    }

    [Fact]
    public async Task ReadAsync_WhenTheUriIsEmpty_ThrowsArgumentException()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(CreateList(), null, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await fixture.Reader.ReadAsync(
                token,
                "",
                fixture.CreateParameters(),
                TokenStatusList.DefaultMaxDecompressedSizeBytes,
                CancellationToken.None
            )
        );

        Assert.Equal("uri", exception.ParamName);
    }

    [Fact]
    public async Task ReadAsync_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(CreateList(), null, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await fixture.Reader.ReadAsync(
                token,
                Uri,
                null!,
                TokenStatusList.DefaultMaxDecompressedSizeBytes,
                CancellationToken.None
            )
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task ReadAsync_WhenTheLimitIsZero_ThrowsArgumentOutOfRangeException()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(CreateList(), null, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await fixture.Reader.ReadAsync(
                token,
                Uri,
                fixture.CreateParameters(),
                0,
                CancellationToken.None
            )
        );

        Assert.Equal("maxDecompressedSizeBytes", exception.ParamName);
    }

    [Fact]
    public async Task ReadAsync_WhenTheParametersLackTheProfile_ThrowsArgumentException()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(CreateList(), null, CancellationToken.None);
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }.UseValidationKeys([fixture.Key]);

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await fixture.Reader.ReadAsync(
                token,
                Uri,
                parameters,
                TokenStatusList.DefaultMaxDecompressedSizeBytes,
                CancellationToken.None
            )
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task ReadAsync_WhenTheCancellationTokenIsCanceled_ThrowsOperationCanceledException()
    {
        await using var fixture = new Fixture();
        var token = await fixture.EncodeAsync(CreateList(), null, CancellationToken.None);
        using var cancellationTokenSource = new CancellationTokenSource();
        await cancellationTokenSource.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await fixture.Reader.ReadAsync(
                token,
                Uri,
                fixture.CreateParameters(),
                TokenStatusList.DefaultMaxDecompressedSizeBytes,
                cancellationTokenSource.Token
            )
        );
    }

    #endregion
}
