// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.StatusLists;
using NCode.Jwt.Profiles;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;

namespace NCode.Jwt.SdJwt.Tests.Verification;

public sealed class SdJwtStatusListResolverTests : BaseTests
{
    private const string Issuer = "https://issuer.example";
    private const string StatusListUri = "https://issuer.example/statuslists/1";

    private static JwtValidationParameters CreateListParameters() =>
        new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [SdJwtTestHost.Es256],
        }.ValidateStatusListToken(Issuer);

    private SdJwtStatusListResolver CreateResolver(ReadOnlyMemory<byte> answer)
    {
        var resolver = CreateStrictMock<IStatusListTokenResolver>();
        resolver
            .Setup(x =>
                x.ResolveAsync(
                    StatusListUri,
                    StatusListToken.JwtMediaType,
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(answer)
            .Verifiable();

        var reader = CreateStrictMock<IJwtStatusListTokenReader>();
        return new SdJwtStatusListResolver(resolver.Object, reader.Object, CreateListParameters());
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheParametersLackTheStatusListProfile_ThrowsArgumentException()
    {
        var resolver = CreateStrictMock<IStatusListTokenResolver>();
        var reader = CreateStrictMock<IJwtStatusListTokenReader>();
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [SdJwtTestHost.Es256],
        };

        Assert.Throws<ArgumentException>(() =>
            new SdJwtStatusListResolver(resolver.Object, reader.Object, parameters)
        );
    }

    [Fact]
    public void Constructor_WhenTheParametersCheckAStatus_ThrowsArgumentException()
    {
        var resolver = CreateStrictMock<IStatusListTokenResolver>();
        var reader = CreateStrictMock<IJwtStatusListTokenReader>();
        var parameters = CreateListParameters()
            .ValidateTokenStatus(resolver.Object, CreateListParameters());

        Assert.Throws<ArgumentException>(() =>
            new SdJwtStatusListResolver(resolver.Object, reader.Object, parameters)
        );
    }

    #endregion

    #region MaxDecompressedSizeBytes Tests

    [Fact]
    public void MaxDecompressedSizeBytes_WhenLessThanOne_ThrowsArgumentOutOfRangeException()
    {
        var resolver = CreateStrictMock<IStatusListTokenResolver>();
        var reader = CreateStrictMock<IJwtStatusListTokenReader>();

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new SdJwtStatusListResolver(resolver.Object, reader.Object, CreateListParameters())
            {
                MaxDecompressedSizeBytes = 0,
            }
        );
    }

    #endregion

    #region ResolveStatusAsync Tests

    [Fact]
    public async Task ResolveStatusAsync_WhenTheAnswerIsEmpty_ThrowsInvalidOperationException()
    {
        var resolver = CreateResolver(ReadOnlyMemory<byte>.Empty);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            resolver
                .ResolveStatusAsync(
                    new StatusListReference(0, StatusListUri),
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task ResolveStatusAsync_WhenTheAnswerIsNotUtf8_ThrowsInvalidStatusList()
    {
        var resolver = CreateResolver(new byte[] { 0xFF });

        var exception = await Assert.ThrowsAsync<StatusListException>(() =>
            resolver
                .ResolveStatusAsync(
                    new StatusListReference(0, StatusListUri),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal(StatusListFailureCodes.InvalidStatusList, exception.FailureCode);
    }

    #endregion
}
