// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1650 decision 6.
public sealed class StatusListTokenBuilderTests
{
    private const string Issuer = "https://issuer.example";
    private const string Uri = "https://issuer.example/statuslists/1";

    /// <summary>
    /// Gets the time the fake clock of the validation reports, which the builders issue the tokens at.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Gets the time the tokens expire, a day after <see cref="UtcNow"/>.
    /// </summary>
    private static DateTimeOffset Expires => UtcNow.AddDays(1);

    /// <summary>
    /// Creates a list of twelve 2-bit statuses: the first is invalid, the fourth suspended and the last is 3.
    /// </summary>
    /// <returns>The new list.</returns>
    private static TokenStatusList CreateList()
    {
        var list = new TokenStatusList(2, 12);
        list.SetStatus(0, TokenStatuses.Invalid);
        list.SetStatus(3, TokenStatuses.Suspended);
        list.SetStatus(11, 3);
        return list;
    }

    /// <summary>
    /// Creates a builder of a status list token over <paramref name="list"/>, issued at <see cref="UtcNow"/>.
    /// </summary>
    /// <param name="credentials">The credentials that sign the token.</param>
    /// <param name="list">The status list.</param>
    /// <returns>The new builder.</returns>
    private static StatusListTokenBuilder CreateBuilder(
        JoseSigningCredentials credentials,
        TokenStatusList list
    ) => new(credentials, Issuer, Uri, list, Expires) { IssuedAt = UtcNow };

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
    public async Task Constructor_WhenTheStatusListIsNull_ThrowsArgumentNullException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new StatusListTokenBuilder(credentials, Issuer, Uri, null!, Expires)
        );

        Assert.Equal("statusList", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var list = CreateList();

        var exception = Assert.Throws<ArgumentException>(() =>
            new StatusListTokenBuilder(credentials, "", Uri, list, Expires)
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheUriIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var list = CreateList();

        var exception = Assert.Throws<ArgumentException>(() =>
            new StatusListTokenBuilder(credentials, Issuer, "", list, Expires)
        );

        Assert.Equal("uri", exception.ParamName);
    }

    #endregion

    #region IssuedAt Property Tests

    [Fact]
    public async Task IssuedAt_WhenNotBeforeTheExpiry_ThrowsArgumentOutOfRangeException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var list = CreateList();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new StatusListTokenBuilder(credentials, Issuer, Uri, list, Expires)
            {
                IssuedAt = Expires,
            }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.StartsWith("The token must expire after it is issued.", exception.Message);
    }

    #endregion

    #region TimeToLive Property Tests

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    [InlineData(1.5)]
    public async Task TimeToLive_WhenNotPositiveWholeSeconds_ThrowsArgumentOutOfRangeException(
        double seconds
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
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
    public async Task Build_WhenCalled_SetsTheTypeAndTheTimes()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var parameters = CreateBuilder(credentials, CreateList()).Build();

        Assert.Equal(JoseTokenTypes.StatusListJwt, parameters.TokenType);
        Assert.True(parameters.EnsureTokenLifetime);
        Assert.Equal(Issuer, parameters.Issuer);
        Assert.Equal(UtcNow, parameters.IssuedAt);
        Assert.Equal(Expires, parameters.Expires);
    }

    [Fact]
    public async Task Build_WhenNoIssuedAtIsSet_LeavesItToTheEncoder()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new StatusListTokenBuilder(credentials, Issuer, Uri, CreateList(), Expires);

        var parameters = builder.Build();

        Assert.Null(parameters.IssuedAt);
        Assert.True(parameters.EnsureTokenLifetime);
    }

    [Fact]
    public async Task Build_WhenCalled_WritesTheSubjectAndTheBits()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var parameters = CreateBuilder(credentials, CreateList()).Build();

        var claims = Assert.IsAssignableFrom<IReadOnlyDictionary<string, object>>(
            parameters.ExtraPayloadClaims
        );
        Assert.Equal(Uri, claims["sub"]);
        var statusList = Assert.IsType<Dictionary<string, object>>(claims["status_list"]);
        Assert.Equal(2, statusList["bits"]);
    }

    [Fact]
    public async Task Build_WhenCalled_WritesAListThatDecompressesToTheStatuses()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var parameters = CreateBuilder(credentials, CreateList()).Build();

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
    public async Task Build_WhenNoTimeToLiveIsSet_WritesNoTtl()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);

        var parameters = CreateBuilder(credentials, CreateList()).Build();

        var claims = Assert.IsAssignableFrom<IReadOnlyDictionary<string, object>>(
            parameters.ExtraPayloadClaims
        );
        Assert.False(claims.ContainsKey("ttl"));
    }

    [Fact]
    public async Task Build_WhenTheTimeToLiveIsTwelveHours_WritesItInSeconds()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new StatusListTokenBuilder(credentials, Issuer, Uri, CreateList(), Expires)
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
    public async Task Build_WhenAStatusIsSetAfterConstruction_DoesNotWriteIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var list = CreateList();
        var builder = CreateBuilder(credentials, list);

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
