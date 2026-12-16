// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Issuance;
using NCode.Cwt.StatusLists;
using NCode.Cwt.Validation;
using NCode.Jose.StatusLists;

namespace NCode.Cwt.Tests.StatusLists;

// See ADR-1648 decision 4, ADR-1650 and ADR-1651.
public class DefaultCwtStatusListTokenServiceTests
{
    private const string Issuer = "https://issuer.example";
    private const string Uri = "https://issuer.example/statuslists/1";

    // draft-ietf-oauth-status-list-21 §4.3: the CBOR status_list map of the 1-bit example of §4.1.
    private const string OneBitStatusListDraftCbor = "A2646269747301636C73744A78DADBB918000217015D";

    // The same map in the core deterministic encoding of RFC 8949 §4.2.1: lst before bits.
    private const string OneBitStatusListDeterministicCbor =
        "A2636C73744A78DADBB918000217015D646269747301";

    private static CwtStatusListTokenParameters CreateParameters(
        CwtTestHost host,
        TokenStatusList list,
        TimeSpan? timeToLive = null
    ) =>
        new()
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            Issuer = Issuer,
            Uri = Uri,
            StatusList = list,
            ExpiresAt = CwtTestHost.StartTime.AddDays(1),
            TimeToLive = timeToLive,
        };

    private static CwtValidationParameters CreateReadParameters(CwtTestHost host) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [Issuer],
            ValidationKeys = [host.EcPublicKey()],
            TokenType = StatusListToken.CwtMediaType,
        };

    private static ICwtStatusListTokenService GetService(CwtTestHost host) =>
        host.Services.GetRequiredService<ICwtStatusListTokenService>();

    private static TokenStatusList CreateOneBitExample()
    {
        var list = new TokenStatusList(1);
        byte[] statuses = [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1];
        foreach (var status in statuses)
        {
            list.Add(status);
        }

        return list;
    }

    private static byte[] Compress(TokenStatusList list)
    {
        var writer = BufferFactory.CreateArrayBufferWriter();
        list.Compress(writer);
        return writer.WrittenSpan.ToArray();
    }

    private static async ValueTask<StatusListException> ReadFailureAsync(
        CwtTestHost host,
        byte[] token,
        string uri,
        int maxDecompressedSizeBytes,
        CancellationToken cancellationToken
    ) =>
        await Assert.ThrowsAsync<StatusListException>(async () =>
            await GetService(host)
                .ReadAsync(
                    token,
                    uri,
                    CreateReadParameters(host),
                    maxDecompressedSizeBytes,
                    cancellationToken
                )
        );

    private static byte[] EncodeStatusList(int bits, byte[] compressed)
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartMap(2);
        writer.WriteTextString("bits");
        writer.WriteInt32(bits);
        writer.WriteTextString("lst");
        writer.WriteByteString(compressed);
        writer.WriteEndMap();
        return writer.Encode();
    }

    private static ValueTask<byte[]> IssueCustomAsync(
        CwtTestHost host,
        string tokenType,
        IReadOnlyDictionary<CoseLabel, CoseValue> additionalClaims,
        CancellationToken cancellationToken
    ) =>
        host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
                Issuer = Issuer,
                Subject = Uri,
                ExpiresAt = CwtTestHost.StartTime.AddDays(1),
                TokenType = tokenType,
                AdditionalClaims = additionalClaims,
            },
            cancellationToken
        );

    /// <summary>
    /// Signs a status list token whose claims are given whole, so a test can leave out a claim the issuer always
    /// writes, such as <c>iat</c>.
    /// </summary>
    /// <param name="host">The test host whose private key signs the token.</param>
    /// <param name="claims">Every claim of the token.</param>
    /// <param name="cancellationToken">A token that cancels the signing.</param>
    /// <returns>The encoded token.</returns>
    private static ValueTask<byte[]> SignListClaimsAsync(
        CwtTestHost host,
        Dictionary<CoseLabel, CoseValue> claims,
        CancellationToken cancellationToken
    ) =>
        host.Serializer.EncodeSign1Async(
            host.Serializer.EncodeMap(claims),
            new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            new CoseEncodingParameters
            {
                ProtectedHeaders = new Dictionary<CoseLabel, CoseValue>
                {
                    [CoseHeaderLabels.Type] = CoseValue.FromTextString(
                        StatusListToken.CwtMediaType
                    ),
                },
            },
            cancellationToken
        );

    private static Dictionary<CoseLabel, CoseValue> CreateValidClaims()
    {
        var compressed = Compress(CreateOneBitExample());
        var encoded = EncodeStatusList(1, compressed);
        return new Dictionary<CoseLabel, CoseValue>
        {
            [CwtClaimKeys.StatusList] = CoseValue.FromEncodedValue(encoded),
        };
    }

    private static async ValueTask<byte[]> IssueListAsync(
        CwtTestHost host,
        CancellationToken cancellationToken
    )
    {
        var parameters = CreateParameters(host, CreateOneBitExample());
        return await GetService(host).IssueAsync(parameters, cancellationToken);
    }

    #region IssueAsync Tests

    [Fact]
    public async Task IssueAsync_WhenGivenTheOneBitExample_WritesTheDeterministicStatusListClaimAndTheType()
    {
        await using var host = new CwtTestHost();
        var parameters = CreateParameters(host, CreateOneBitExample());

        var token = await GetService(host).IssueAsync(parameters, CancellationToken.None);

        var info = host.Serializer.Inspect(token, null);
        Assert.True(info.ProtectedHeaders[CoseHeaderLabels.Type].TryGetTextString(out var type));
        Assert.Equal(StatusListToken.CwtMediaType, type);
        var verified = host.Serializer.Verify(
            token,
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys = [host.EcPublicKey()],
            }
        );
        var claims = host.Serializer.DecodeMap(verified.Content);
        var expected = CwtTestHost.Hex(OneBitStatusListDeterministicCbor);
        Assert.Equal(expected, claims[CwtClaimKeys.StatusList].EncodedValue.ToArray());
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    public async Task IssueAsync_WhenTheListIsRead_ReadsBackEveryIndexAndTheClaims(int bits)
    {
        await using var host = new CwtTestHost();
        const int count = 200;
        var modulus = 1 << bits;
        var list = new TokenStatusList(bits, count);
        for (var index = 0; index < count; index++)
        {
            list.SetStatus(index, (byte)(index % modulus));
        }

        var parameters = CreateParameters(host, list, TimeSpan.FromHours(12));
        var service = GetService(host);

        var token = await service.IssueAsync(parameters, CancellationToken.None);
        var statusListToken = await service.ReadAsync(
            token,
            Uri,
            CreateReadParameters(host),
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(Issuer, statusListToken.Issuer);
        Assert.Equal(Uri, statusListToken.Subject);
        Assert.Equal(CwtTestHost.StartTime, statusListToken.IssuedAt);
        Assert.Equal(CwtTestHost.StartTime.AddDays(1), statusListToken.ExpiresAt);
        Assert.Equal(TimeSpan.FromHours(12), statusListToken.TimeToLive);
        Assert.Equal(count, statusListToken.StatusList.Count);
        for (var index = 0; index < count; index++)
        {
            Assert.Equal(index % modulus, statusListToken.StatusList.GetStatus(index));
        }
    }

    [Fact]
    public async Task IssueAsync_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtStatusListTokenParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            Issuer = "",
            Uri = Uri,
            StatusList = CreateOneBitExample(),
            ExpiresAt = CwtTestHost.StartTime.AddDays(1),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await GetService(host).IssueAsync(parameters, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task IssueAsync_WhenTheUriIsEmpty_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtStatusListTokenParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            Issuer = Issuer,
            Uri = "",
            StatusList = CreateOneBitExample(),
            ExpiresAt = CwtTestHost.StartTime.AddDays(1),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await GetService(host).IssueAsync(parameters, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    [InlineData(1.5)]
    public async Task IssueAsync_WhenTheTimeToLiveIsNotPositiveWholeSeconds_ThrowsArgumentOutOfRangeException(
        double seconds
    )
    {
        await using var host = new CwtTestHost();
        var parameters = CreateParameters(
            host,
            CreateOneBitExample(),
            TimeSpan.FromSeconds(seconds)
        );

        var exception = await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await GetService(host).IssueAsync(parameters, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    #endregion

    #region ReadAsync Tests

    [Fact]
    public async Task ReadAsync_WhenTheStatusListIsInTheDraftsExampleOrder_ReadsIt()
    {
        await using var host = new CwtTestHost();
        var claims = new Dictionary<CoseLabel, CoseValue>
        {
            [CwtClaimKeys.StatusList] = CoseValue.FromEncodedValue(
                CwtTestHost.Hex(OneBitStatusListDraftCbor)
            ),
        };
        var token = await IssueCustomAsync(
            host,
            StatusListToken.CwtMediaType,
            claims,
            CancellationToken.None
        );

        var statusListToken = await GetService(host)
            .ReadAsync(
                token,
                Uri,
                CreateReadParameters(host),
                TokenStatusList.DefaultMaxDecompressedSizeBytes,
                CancellationToken.None
            );

        var expected = CreateOneBitExample();
        Assert.Equal(16, statusListToken.StatusList.Count);
        for (var index = 0; index < expected.Count; index++)
        {
            Assert.Equal(expected.GetStatus(index), statusListToken.StatusList.GetStatus(index));
        }
    }

    [Fact]
    public async Task ReadAsync_WhenTheSignatureIsChanged_FailsWithInvalidSignature()
    {
        await using var host = new CwtTestHost();
        var token = await IssueListAsync(host, CancellationToken.None);
        token[^1] ^= 0x01;

        var exception = await ReadFailureAsync(
            host,
            token,
            Uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(CoseFailureCodes.InvalidSignature, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenTheUriIsAnother_FailsWithInvalidSubject()
    {
        await using var host = new CwtTestHost();
        var token = await IssueListAsync(host, CancellationToken.None);

        var exception = await ReadFailureAsync(
            host,
            token,
            "https://issuer.example/statuslists/2",
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidSubject, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenTheTokenHasExpired_FailsWithExpired()
    {
        await using var host = new CwtTestHost();
        var token = await IssueListAsync(host, CancellationToken.None);
        host.TimeProvider.Advance(TimeSpan.FromDays(1) + TimeSpan.FromMinutes(10));

        var exception = await ReadFailureAsync(
            host,
            token,
            Uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.Expired, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenTheListExceedsTheLimit_FailsWithStatusListTooLarge()
    {
        await using var host = new CwtTestHost();
        var token = await IssueListAsync(host, CancellationToken.None);

        var exception = await ReadFailureAsync(host, token, Uri, 1, CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.StatusListTooLarge, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenTheTypeIsAnother_FailsWithInvalidTokenType()
    {
        await using var host = new CwtTestHost();
        var token = await IssueCustomAsync(
            host,
            "application/other+cwt",
            CreateValidClaims(),
            CancellationToken.None
        );

        var exception = await ReadFailureAsync(
            host,
            token,
            Uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidTokenType, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenThereIsNoStatusListClaim_FailsWithMissingClaim()
    {
        await using var host = new CwtTestHost();
        var token = await IssueCustomAsync(
            host,
            StatusListToken.CwtMediaType,
            new Dictionary<CoseLabel, CoseValue>(),
            CancellationToken.None
        );

        var exception = await ReadFailureAsync(
            host,
            token,
            Uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.MissingClaim, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenThereIsNoIatClaim_FailsWithInvalidLifetime()
    {
        await using var host = new CwtTestHost();
        var claims = CreateValidClaims();
        claims[CwtClaimKeys.Issuer] = CoseValue.FromTextString(Issuer);
        claims[CwtClaimKeys.Subject] = CoseValue.FromTextString(Uri);
        claims[CwtClaimKeys.ExpirationTime] = CoseValue.FromInt64(
            CwtTestHost.StartTime.AddDays(1).ToUnixTimeSeconds()
        );
        var token = await SignListClaimsAsync(host, claims, CancellationToken.None);

        var exception = await ReadFailureAsync(
            host,
            token,
            Uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidLifetime, exception.FailureCode);
        Assert.Equal("The status list token has no 'iat' claim.", exception.Message);
    }

    [Fact]
    public async Task ReadAsync_WhenBitsIsNotSupported_FailsWithInvalidStatusList()
    {
        await using var host = new CwtTestHost();
        var compressed = Compress(CreateOneBitExample());
        var claims = new Dictionary<CoseLabel, CoseValue>
        {
            [CwtClaimKeys.StatusList] = CoseValue.FromEncodedValue(EncodeStatusList(3, compressed)),
        };
        var token = await IssueCustomAsync(
            host,
            StatusListToken.CwtMediaType,
            claims,
            CancellationToken.None
        );

        var exception = await ReadFailureAsync(
            host,
            token,
            Uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidStatusList, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenLstIsNotAByteString_FailsWithInvalidStatusList()
    {
        await using var host = new CwtTestHost();
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartMap(2);
        writer.WriteTextString("bits");
        writer.WriteInt32(1);
        writer.WriteTextString("lst");
        writer.WriteTextString("eNpjAAAAAQAB");
        writer.WriteEndMap();
        var claims = new Dictionary<CoseLabel, CoseValue>
        {
            [CwtClaimKeys.StatusList] = CoseValue.FromEncodedValue(writer.Encode()),
        };
        var token = await IssueCustomAsync(
            host,
            StatusListToken.CwtMediaType,
            claims,
            CancellationToken.None
        );

        var exception = await ReadFailureAsync(
            host,
            token,
            Uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidStatusList, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenTtlIsZero_FailsWithInvalidClaim()
    {
        await using var host = new CwtTestHost();
        var claims = CreateValidClaims();
        claims[CwtClaimKeys.TimeToLive] = CoseValue.FromInt64(0);
        var token = await IssueCustomAsync(
            host,
            StatusListToken.CwtMediaType,
            claims,
            CancellationToken.None
        );

        var exception = await ReadFailureAsync(
            host,
            token,
            Uri,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidClaim, exception.FailureCode);
    }

    [Fact]
    public async Task ReadAsync_WhenTheParametersHaveAnotherTokenType_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var token = await IssueListAsync(host, CancellationToken.None);
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [Issuer],
            ValidationKeys = [host.EcPublicKey()],
            TokenType = "application/other+cwt",
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await GetService(host)
                .ReadAsync(
                    token,
                    Uri,
                    parameters,
                    TokenStatusList.DefaultMaxDecompressedSizeBytes,
                    CancellationToken.None
                )
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith(
            "The TokenType of the parameters of a status list token must be 'application/statuslist+cwt'.",
            exception.Message
        );
    }

    [Fact]
    public async Task ReadAsync_WhenTheUriIsEmpty_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var token = await IssueListAsync(host, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await GetService(host)
                .ReadAsync(
                    token,
                    "",
                    CreateReadParameters(host),
                    TokenStatusList.DefaultMaxDecompressedSizeBytes,
                    CancellationToken.None
                )
        );

        Assert.Equal("uri", exception.ParamName);
    }

    [Fact]
    public async Task ReadAsync_WhenTheLimitIsZero_ThrowsArgumentOutOfRangeException()
    {
        await using var host = new CwtTestHost();
        var token = await IssueListAsync(host, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await GetService(host)
                .ReadAsync(token, Uri, CreateReadParameters(host), 0, CancellationToken.None)
        );

        Assert.Equal("maxDecompressedSizeBytes", exception.ParamName);
    }

    #endregion
}
