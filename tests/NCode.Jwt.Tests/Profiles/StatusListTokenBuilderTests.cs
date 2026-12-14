// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Profiles;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1650 decision 6.
public sealed class StatusListTokenBuilderTests
{
    private const string Issuer = "https://issuer.example";
    private const string Uri = "https://issuer.example/statuslists/1";

    private static DateTimeOffset UtcNow { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private static DateTimeOffset Expires { get; } = UtcNow.AddDays(1);

    private static JoseSigningCredentials CreateCredentials()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton<TimeProvider>(new FakeTimeProvider(UtcNow));
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        using var provider = serviceCollection.BuildServiceProvider();

        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(
            algorithms.TryGetSignatureAlgorithm(
                AlgorithmCodes.DigitalSignature.HmacSha256,
                out var hs256
            )
        );
        return new JoseSigningCredentials(key, hs256);
    }

    private static TokenStatusList CreateList()
    {
        var list = new TokenStatusList(2, 12);
        list.SetStatus(0, TokenStatuses.Invalid);
        list.SetStatus(3, TokenStatuses.Suspended);
        list.SetStatus(11, 3);
        return list;
    }

    private static StatusListTokenBuilder CreateBuilder(TokenStatusList list) =>
        new(CreateCredentials(), Issuer, Uri, list, Expires) { IssuedAt = UtcNow };

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheSigningCredentialsAreNull_ThrowsArgumentNullException()
    {
        var list = CreateList();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new StatusListTokenBuilder(null!, Issuer, Uri, list, Expires)
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheStatusListIsNull_ThrowsArgumentNullException()
    {
        var credentials = CreateCredentials();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new StatusListTokenBuilder(credentials, Issuer, Uri, null!, Expires)
        );

        Assert.Equal("statusList", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        var credentials = CreateCredentials();
        var list = CreateList();

        var exception = Assert.Throws<ArgumentException>(() =>
            new StatusListTokenBuilder(credentials, "", Uri, list, Expires)
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheUriIsEmpty_ThrowsArgumentException()
    {
        var credentials = CreateCredentials();
        var list = CreateList();

        var exception = Assert.Throws<ArgumentException>(() =>
            new StatusListTokenBuilder(credentials, Issuer, "", list, Expires)
        );

        Assert.Equal("uri", exception.ParamName);
    }

    #endregion

    #region IssuedAt Property Tests

    [Fact]
    public void IssuedAt_WhenNotBeforeTheExpiry_ThrowsArgumentOutOfRangeException()
    {
        var credentials = CreateCredentials();
        var list = CreateList();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new StatusListTokenBuilder(credentials, Issuer, Uri, list, Expires)
            {
                IssuedAt = Expires,
            }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion

    #region TimeToLive Property Tests

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    [InlineData(1.5)]
    public void TimeToLive_WhenNotPositiveWholeSeconds_ThrowsArgumentOutOfRangeException(
        double seconds
    )
    {
        var credentials = CreateCredentials();
        var list = CreateList();
        var timeToLive = TimeSpan.FromSeconds(seconds);

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new StatusListTokenBuilder(credentials, Issuer, Uri, list, Expires)
            {
                IssuedAt = UtcNow,
                TimeToLive = timeToLive,
            }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion

    #region Build Tests

    [Fact]
    public void Build_WhenCalled_SetsTheTypeAndTheTimes()
    {
        var parameters = CreateBuilder(CreateList()).Build();

        Assert.Equal(JoseTokenTypes.StatusListJwt, parameters.TokenType);
        Assert.True(parameters.EnsureTokenLifetime);
        Assert.Equal(Issuer, parameters.Issuer);
        Assert.Equal(UtcNow, parameters.IssuedAt);
        Assert.Equal(Expires, parameters.Expires);
    }

    [Fact]
    public void Build_WhenNoIssuedAtIsSet_LeavesItToTheEncoder()
    {
        var builder = new StatusListTokenBuilder(
            CreateCredentials(),
            Issuer,
            Uri,
            CreateList(),
            Expires
        );

        var parameters = builder.Build();

        Assert.Null(parameters.IssuedAt);
        Assert.True(parameters.EnsureTokenLifetime);
    }

    [Fact]
    public void Build_WhenCalled_WritesTheSubjectAndTheBits()
    {
        var parameters = CreateBuilder(CreateList()).Build();

        var claims = Assert.IsAssignableFrom<IReadOnlyDictionary<string, object>>(
            parameters.ExtraPayloadClaims
        );
        Assert.Equal(Uri, claims["sub"]);
        var statusList = Assert.IsType<Dictionary<string, object>>(claims["status_list"]);
        Assert.Equal(2, statusList["bits"]);
    }

    [Fact]
    public void Build_WhenCalled_WritesAListThatDecompressesToTheStatuses()
    {
        var parameters = CreateBuilder(CreateList()).Build();

        var claims = Assert.IsAssignableFrom<IReadOnlyDictionary<string, object>>(
            parameters.ExtraPayloadClaims
        );
        var statusList = Assert.IsType<Dictionary<string, object>>(claims["status_list"]);
        var lst = Assert.IsType<string>(statusList["lst"]);
        var compressed = BinaryTextEncoding.DecodeToArray(lst, BinaryTextFormat.Base64UrlStrict);
        var actual = TokenStatusList.Decompress(
            2,
            compressed,
            TokenStatusList.DefaultMaxDecompressedSizeBytes
        );
        Assert.Equal(12, actual.Count);
        Assert.Equal(TokenStatuses.Invalid, actual.GetStatus(0));
        Assert.Equal(TokenStatuses.Valid, actual.GetStatus(1));
        Assert.Equal(TokenStatuses.Suspended, actual.GetStatus(3));
        Assert.Equal(3, actual.GetStatus(11));
    }

    [Fact]
    public void Build_WhenNoTimeToLiveIsSet_WritesNoTtl()
    {
        var parameters = CreateBuilder(CreateList()).Build();

        var claims = Assert.IsAssignableFrom<IReadOnlyDictionary<string, object>>(
            parameters.ExtraPayloadClaims
        );
        Assert.False(claims.ContainsKey("ttl"));
    }

    [Fact]
    public void Build_WhenTheTimeToLiveIsTwelveHours_WritesItInSeconds()
    {
        var builder = new StatusListTokenBuilder(
            CreateCredentials(),
            Issuer,
            Uri,
            CreateList(),
            Expires
        )
        {
            IssuedAt = UtcNow,
            TimeToLive = TimeSpan.FromHours(12),
        };

        var parameters = builder.Build();

        var claims = Assert.IsAssignableFrom<IReadOnlyDictionary<string, object>>(
            parameters.ExtraPayloadClaims
        );
        Assert.Equal(43200L, claims["ttl"]);
    }

    [Fact]
    public void Build_WhenAStatusIsSetAfterConstruction_DoesNotWriteIt()
    {
        var list = CreateList();
        var builder = CreateBuilder(list);

        list.SetStatus(5, TokenStatuses.Invalid);

        var parameters = builder.Build();
        var claims = Assert.IsAssignableFrom<IReadOnlyDictionary<string, object>>(
            parameters.ExtraPayloadClaims
        );
        var statusList = Assert.IsType<Dictionary<string, object>>(claims["status_list"]);
        var lst = Assert.IsType<string>(statusList["lst"]);
        var compressed = BinaryTextEncoding.DecodeToArray(lst, BinaryTextFormat.Base64UrlStrict);
        var actual = TokenStatusList.Decompress(
            2,
            compressed,
            TokenStatusList.DefaultMaxDecompressedSizeBytes
        );
        Assert.Equal(TokenStatuses.Valid, actual.GetStatus(5));
    }

    #endregion
}
