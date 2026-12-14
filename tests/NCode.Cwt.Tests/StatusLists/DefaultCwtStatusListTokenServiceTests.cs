// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Cose;
using NCode.Cose.Algorithms;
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
    private const string OneBitStatusListCbor = "A2646269747301636C73744A78DADBB918000217015D";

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

    #region IssueAsync Tests

    [Fact]
    public async Task IssueAsync_WhenGivenTheOneBitExample_WritesTheDraftsStatusListClaimAndTheType()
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
        var expected = CwtTestHost.Hex(OneBitStatusListCbor);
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

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await GetService(host).IssueAsync(parameters, CancellationToken.None)
        );
    }

    #endregion
}
