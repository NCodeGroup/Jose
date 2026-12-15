// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1650 and ADR-1651 decision 3.
public sealed class StatusListTokenRequirementHandlerTests
{
    private static DateTimeOffset UtcNow { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private static Dictionary<string, object> CreateStatusList() =>
        new(StringComparer.Ordinal)
        {
            [StatusListMemberNames.Bits] = 1,
            [StatusListMemberNames.Lst] = "eNpjAAAAAQAB",
        };

    private static Dictionary<string, object> CreateClaims() =>
        new(StringComparer.Ordinal) { [JoseClaimNames.Payload.StatusList] = CreateStatusList() };

    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        IReadOnlyDictionary<string, object> claims,
        CancellationToken cancellationToken
    )
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton<TimeProvider>(new FakeTimeProvider(UtcNow));
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        await using var provider = serviceCollection.BuildServiceProvider();

        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(32)
            );
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(
            algorithms.TryGetSignatureAlgorithm(
                AlgorithmNames.DigitalSignature.HmacSha256,
                out var hs256
            )
        );
        var encodingParameters = new JwtEncodingParameters
        {
            TokenType = JoseTokenTypes.StatusListJwt,
            EnsureTokenLifetime = false,
            SigningCredentials = new JoseSigningCredentials(key, hs256),
            ExtraPayloadClaims = claims,
        };
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(encodingParameters, cancellationToken);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .AddRequirement(new StatusListTokenRequirement());

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    #region HandleRequirementAsync Tests

    [Fact]
    public async Task HandleRequirementAsync_WhenTheClaimIsValid_Succeeds()
    {
        var result = await IssueAndValidateAsync(CreateClaims(), CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData(1L)]
    [InlineData(43200L)]
    // 922337203685 is the most whole seconds a TimeSpan holds.
    [InlineData(922337203685L)]
    public async Task HandleRequirementAsync_WhenTheTtlIsAPositiveWholeNumber_Succeeds(long ttl)
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Ttl] = ttl;

        var result = await IssueAndValidateAsync(claims, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData("1.0")]
    [InlineData("1e0")]
    public async Task HandleRequirementAsync_WhenBitsIsAWholeNumberInAnotherForm_Succeeds(
        string json
    )
    {
        var claims = CreateClaims();
        var statusList = CreateStatusList();
        statusList[StatusListMemberNames.Bits] = JsonElement.Parse(json);
        claims[JoseClaimNames.Payload.StatusList] = statusList;

        var result = await IssueAndValidateAsync(claims, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData("60.0")]
    [InlineData("6e1")]
    public async Task HandleRequirementAsync_WhenTheTtlIsAWholeNumberInAnotherForm_Succeeds(
        string json
    )
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Ttl] = JsonElement.Parse(json);

        var result = await IssueAndValidateAsync(claims, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData(3)]
    [InlineData("1")]
    [InlineData(null)]
    public async Task HandleRequirementAsync_WhenBitsIsNotSupported_FailsWithInvalidStatusList(
        object? bits
    )
    {
        var claims = CreateClaims();
        var statusList = CreateStatusList();
        if (bits is null)
            statusList.Remove(StatusListMemberNames.Bits);
        else
            statusList[StatusListMemberNames.Bits] = bits;
        claims[JoseClaimNames.Payload.StatusList] = statusList;

        var result = await IssueAndValidateAsync(claims, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidStatusList, result.FailureCode);
    }

    [Theory]
    [InlineData(5)]
    [InlineData("a+b")]
    [InlineData(null)]
    public async Task HandleRequirementAsync_WhenLstIsNotBase64Url_FailsWithInvalidStatusList(
        object? lst
    )
    {
        var claims = CreateClaims();
        var statusList = CreateStatusList();
        if (lst is null)
            statusList.Remove(StatusListMemberNames.Lst);
        else
            statusList[StatusListMemberNames.Lst] = lst;
        claims[JoseClaimNames.Payload.StatusList] = statusList;

        var result = await IssueAndValidateAsync(claims, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidStatusList, result.FailureCode);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-5L)]
    [InlineData(1.5)]
    [InlineData(922337203686L)]
    [InlineData("60")]
    public async Task HandleRequirementAsync_WhenTtlIsNotAPositiveWholeNumber_FailsWithInvalidClaim(
        object ttl
    )
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Ttl] = ttl;

        var result = await IssueAndValidateAsync(claims, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, result.FailureCode);
    }

    [Fact]
    public async Task HandleRequirementAsync_WhenThereIsNoStatusList_FailsWithInvalidToken()
    {
        var claims = new Dictionary<string, object>(StringComparer.Ordinal);

        var result = await IssueAndValidateAsync(claims, CancellationToken.None);

        // The handler leaves its requirement pending, so the validator fails the unmet requirement with invalid_token.
        Assert.Equal(JwtValidationFailureCodes.InvalidToken, result.FailureCode);
    }

    #endregion
}
