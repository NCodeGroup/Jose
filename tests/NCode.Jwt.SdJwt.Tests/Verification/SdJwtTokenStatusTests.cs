// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.StatusLists;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Presentation;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;

namespace NCode.Jwt.SdJwt.Tests.Verification;

// See ADR-1651 decision 5: the requirement goes on the issuer-signed JWT's parameters.
public sealed class SdJwtTokenStatusTests : BaseTests
{
    private const string Issuer = "https://issuer.example";
    private const string StatusListUri = "https://issuer.example/statuslists/1";

    /// <summary>
    /// The claims of the credentials the tests issue, which hold no <c>status</c> claim: the issuance parameters write
    /// it.
    /// </summary>
    private const string ClaimsJson = $$"""
        {
          "iss": "{{Issuer}}",
          "given_name": "John"
        }
        """;

    private SdJwtTestHost Host { get; } = new();

    protected override async ValueTask DisposeAsyncCore()
    {
        await Host.DisposeAsync();
        await base.DisposeAsyncCore();
    }

    private async ValueTask<string> EncodeListTokenAsync(CancellationToken cancellationToken)
    {
        var list = new TokenStatusList(2, 8);
        list.SetStatus(1, TokenStatuses.Invalid);
        list.SetStatus(2, TokenStatuses.Suspended);
        var issuedAt = Host.TimeProvider.GetUtcNow();
        var builder = new StatusListTokenBuilder(
            Host.IssuerCredentials,
            Issuer,
            StatusListUri,
            list,
            issuedAt.AddDays(1)
        )
        {
            IssuedAt = issuedAt,
        };
        return await Host
            .ServiceProvider.GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), cancellationToken);
    }

    private async ValueTask<SdJwtVerificationResult> IssueAndVerifyAsync(
        long index,
        CancellationToken cancellationToken
    )
    {
        var listToken = await EncodeListTokenAsync(cancellationToken);
        var resolver = CreateStrictMock<IStatusListTokenResolver>();
        resolver
            .Setup(x =>
                x.ResolveAsync(
                    StatusListUri,
                    StatusListToken.JwtMediaType,
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(new ReadOnlyMemory<byte>(SecureEncoding.UTF8.GetBytes(listToken)))
            .Verifiable();
        var listParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [SdJwtTestHost.Es256],
        }
            .UseValidationKeys([Host.IssuerKey])
            .ValidateStatusListToken(Issuer);

        var presentation = await CreatePresentationAsync(index, cancellationToken);
        var parameters = new SdJwtVerificationParameters
        {
            IssuerJwtParameters = Host.CreateIssuerJwtParameters()
                .ValidateTokenStatus(resolver.Object, listParameters),
        };

        return await Host.Verifier.VerifyAsync(presentation, parameters, cancellationToken);
    }

    private async ValueTask<string> CreatePresentationAsync(
        long? index,
        CancellationToken cancellationToken
    )
    {
        var issued = await Host.Issuer.IssueAsync(
            new SdJwtIssuanceParameters
            {
                SigningCredentials = Host.IssuerCredentials,
                Claims = JsonElement.Parse(ClaimsJson),
                StatusListReference = index.HasValue
                    ? new StatusListReference(index.Value, StatusListUri)
                    : null,
            },
            cancellationToken
        );
        return await Host.Holder.CreatePresentationAsync(
            new SdJwtPresentationParameters
            {
                SdJwt = issued,
                Disclosures = [.. issued.Disclosures],
            },
            cancellationToken
        );
    }

    private async ValueTask<SdJwtVerificationResult> VerifyWithStatusCheckAsync(
        long? index,
        bool isReachable,
        bool acceptUnavailableStatus,
        CancellationToken cancellationToken
    )
    {
        var resolver = CreateStrictMock<IStatusListTokenResolver>();
        if (index.HasValue)
        {
            var setup = resolver.Setup(x =>
                x.ResolveAsync(
                    StatusListUri,
                    StatusListToken.JwtMediaType,
                    It.IsAny<CancellationToken>()
                )
            );
            if (isReachable)
            {
                var listToken = await EncodeListTokenAsync(cancellationToken);
                setup
                    .ReturnsAsync(new ReadOnlyMemory<byte>(SecureEncoding.UTF8.GetBytes(listToken)))
                    .Verifiable();
            }
            else
            {
                setup
                    .ThrowsAsync(new HttpRequestException("The status list host is unreachable."))
                    .Verifiable();
            }
        }

        var listParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [SdJwtTestHost.Es256],
        }
            .UseValidationKeys([Host.IssuerKey])
            .ValidateStatusListToken(Issuer);

        var presentation = await CreatePresentationAsync(index, cancellationToken);
        var parameters = new SdJwtVerificationParameters
        {
            IssuerJwtParameters = Host.CreateIssuerJwtParameters(),
            StatusCheck = new SdJwtStatusCheck(
                new SdJwtStatusListResolver(
                    resolver.Object,
                    Host.ServiceProvider.GetRequiredService<IJwtStatusListTokenReader>(),
                    listParameters
                )
            )
            {
                AcceptUnavailableStatus = acceptUnavailableStatus,
            },
        };

        return await Host.Verifier.VerifyAsync(presentation, parameters, cancellationToken);
    }

    #region VerifyAsync Tests

    [Fact]
    public async Task VerifyAsync_WhenTheStatusIsValid_Succeeds()
    {
        var result = await IssueAndVerifyAsync(0, CancellationToken.None);

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task VerifyAsync_WhenTheCredentialIsRevoked_FailsWithTokenRevoked()
    {
        var result = await IssueAndVerifyAsync(1, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.TokenRevoked, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_WithAStatusCheckWhenTheStatusIsValid_Succeeds()
    {
        var result = await VerifyWithStatusCheckAsync(
            0,
            isReachable: true,
            acceptUnavailableStatus: false,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task VerifyAsync_WithAStatusCheckWhenTheCredentialIsRevoked_FailsWithTokenRevoked()
    {
        var result = await VerifyWithStatusCheckAsync(
            1,
            isReachable: true,
            acceptUnavailableStatus: false,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.TokenRevoked, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_WithAStatusCheckWhenTheCredentialIsSuspended_FailsWithTokenSuspended()
    {
        var result = await VerifyWithStatusCheckAsync(
            2,
            isReachable: true,
            acceptUnavailableStatus: false,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.TokenSuspended, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_WithAStatusCheckWhenTheListIsUnreachable_FailsWithStatusListUnavailable()
    {
        var result = await VerifyWithStatusCheckAsync(
            0,
            isReachable: false,
            acceptUnavailableStatus: false,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.StatusListUnavailable, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_WithAStatusCheckThatAcceptsAnUnreachableList_Succeeds()
    {
        var result = await VerifyWithStatusCheckAsync(
            0,
            isReachable: false,
            acceptUnavailableStatus: true,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task VerifyAsync_WithAStatusCheckThatAcceptsAnUnreachableListWhenRevoked_FailsWithTokenRevoked()
    {
        var result = await VerifyWithStatusCheckAsync(
            1,
            isReachable: true,
            acceptUnavailableStatus: true,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.TokenRevoked, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_WithAStatusCheckWhenTheIndexIsPastTheEnd_FailsWithStatusIndexOutOfRange()
    {
        var result = await VerifyWithStatusCheckAsync(
            9,
            isReachable: true,
            acceptUnavailableStatus: false,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.StatusIndexOutOfRange, result.FailureCode);
    }

    [Fact]
    public async Task VerifyAsync_WithAStatusCheckWhenTheCredentialHasNoStatus_FailsWithInvalidStatusReference()
    {
        var result = await VerifyWithStatusCheckAsync(
            null,
            isReachable: true,
            acceptUnavailableStatus: false,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.InvalidStatusReference, result.FailureCode);
    }

    #endregion
}
