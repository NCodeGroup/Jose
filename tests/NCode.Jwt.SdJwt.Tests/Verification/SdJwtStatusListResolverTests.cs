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

        var exception = Assert.Throws<ArgumentException>(() =>
            new SdJwtStatusListResolver(resolver.Object, reader.Object, parameters)
        );

        Assert.Equal("statusListTokenParameters", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheParametersCheckAStatus_ThrowsArgumentException()
    {
        var resolver = CreateStrictMock<IStatusListTokenResolver>();
        var reader = CreateStrictMock<IJwtStatusListTokenReader>();
        var parameters = CreateListParameters()
            .ValidateTokenStatus(resolver.Object, CreateListParameters());

        var exception = Assert.Throws<ArgumentException>(() =>
            new SdJwtStatusListResolver(resolver.Object, reader.Object, parameters)
        );

        Assert.Equal("statusListTokenParameters", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheResolverIsNull_ThrowsArgumentNullException()
    {
        var reader = CreateStrictMock<IJwtStatusListTokenReader>();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new SdJwtStatusListResolver(null!, reader.Object, CreateListParameters())
        );

        Assert.Equal("resolver", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheReaderIsNull_ThrowsArgumentNullException()
    {
        var resolver = CreateStrictMock<IStatusListTokenResolver>();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new SdJwtStatusListResolver(resolver.Object, null!, CreateListParameters())
        );

        Assert.Equal("reader", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        var resolver = CreateStrictMock<IStatusListTokenResolver>();
        var reader = CreateStrictMock<IJwtStatusListTokenReader>();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new SdJwtStatusListResolver(resolver.Object, reader.Object, null!)
        );

        Assert.Equal("statusListTokenParameters", exception.ParamName);
    }

    #endregion

    #region MaxDecompressedSizeBytes Tests

    [Fact]
    public void MaxDecompressedSizeBytes_WhenLessThanOne_ThrowsArgumentOutOfRangeException()
    {
        var resolver = CreateStrictMock<IStatusListTokenResolver>();
        var reader = CreateStrictMock<IJwtStatusListTokenReader>();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new SdJwtStatusListResolver(resolver.Object, reader.Object, CreateListParameters())
            {
                MaxDecompressedSizeBytes = 0,
            }
        );

        Assert.Equal("value", exception.ParamName);
    }

    [Fact]
    public void MaxDecompressedSizeBytes_WhenOne_IsAccepted()
    {
        var resolver = CreateStrictMock<IStatusListTokenResolver>();
        var reader = CreateStrictMock<IJwtStatusListTokenReader>();

        var statusListResolver = new SdJwtStatusListResolver(
            resolver.Object,
            reader.Object,
            CreateListParameters()
        )
        {
            MaxDecompressedSizeBytes = 1,
        };

        Assert.Equal(1, statusListResolver.MaxDecompressedSizeBytes);
    }

    #endregion

    #region ResolveStatusAsync Tests

    [Fact]
    public async Task ResolveStatusAsync_WhenTheReferenceIsNull_ThrowsArgumentNullException()
    {
        var tokenResolver = CreateStrictMock<IStatusListTokenResolver>();
        var reader = CreateStrictMock<IJwtStatusListTokenReader>();
        var resolver = new SdJwtStatusListResolver(
            tokenResolver.Object,
            reader.Object,
            CreateListParameters()
        );

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            resolver.ResolveStatusAsync(null!, CancellationToken.None).AsTask()
        );

        Assert.Equal("reference", exception.ParamName);
    }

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
