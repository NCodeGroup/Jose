// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Moq;
using NCode.Cose;
using NCode.Cwt.Validation;
using NCode.Jose.StatusLists;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Tests.Validation;

// See ADR-1651 decisions 4 and 6 and ADR-1666.
public sealed class CwtTokenStatusCheckerTests : IDisposable
{
    /// <summary>
    /// Creates the claims of a token with the given <c>status</c> claim.
    /// </summary>
    /// <param name="status">The value of the <c>status</c> claim, or <see langword="null"/> for none.</param>
    /// <returns>The claims.</returns>
    private static CwtClaimsSet Claims(CoseValue? status)
    {
        var claims = new Dictionary<CoseLabel, CoseValue>();
        if (status is { } value)
            claims[CwtClaimKeys.Status] = value;

        return new CwtClaimsSet { Claims = claims };
    }

    /// <summary>
    /// Creates the claims of a token that names the status list token at <see cref="StatusListTestTokens.ListUri"/>.
    /// </summary>
    /// <param name="index">The index of the token's status in its list.</param>
    /// <returns>The claims.</returns>
    private static CwtClaimsSet ReferencingClaims(long index) =>
        Claims(StatusListTestTokens.StatusClaim(index, StatusListTestTokens.ListUri));

    /// <summary>
    /// Runs the check over the host's validator.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="claims">The claims of the token.</param>
    /// <param name="check">The check to apply.</param>
    /// <param name="cancellationToken">A token that cancels the check.</param>
    /// <returns>The refusal, or <see langword="null"/> when the status is accepted.</returns>
    private static async ValueTask<CwtValidationResult?> CheckAsync(
        CwtTestHost host,
        CwtClaimsSet claims,
        CwtTokenStatusCheck check,
        CancellationToken cancellationToken
    ) => await CwtTokenStatusChecker.CheckAsync(host.Validator, claims, check, cancellationToken);

    private MockRepository MockRepository { get; } = new(MockBehavior.Strict);

    public void Dispose() => MockRepository.Verify();

    /// <summary>
    /// Creates a strict resolver mock without setups.
    /// </summary>
    /// <returns>The mock.</returns>
    private Mock<IStatusListTokenResolver> CreateResolver() =>
        MockRepository.Create<IStatusListTokenResolver>();

    /// <summary>
    /// Creates a resolver that answers the status list token for its URI.
    /// </summary>
    /// <param name="listToken">The bytes to answer.</param>
    /// <returns>The resolver.</returns>
    private IStatusListTokenResolver CreateAnsweringResolver(byte[] listToken)
    {
        var mock = CreateResolver();
        mock.Setup(x =>
                x.ResolveAsync(
                    StatusListTestTokens.ListUri,
                    StatusListToken.CwtMediaType,
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(new ReadOnlyMemory<byte>(listToken))
            .Verifiable();
        return mock.Object;
    }

    /// <summary>
    /// Creates a resolver that throws for its URI.
    /// </summary>
    /// <param name="exception">The exception to throw.</param>
    /// <returns>The resolver.</returns>
    private IStatusListTokenResolver CreateFailingResolver(Exception exception)
    {
        var mock = CreateResolver();
        mock.Setup(x =>
                x.ResolveAsync(
                    StatusListTestTokens.ListUri,
                    StatusListToken.CwtMediaType,
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(exception)
            .Verifiable();
        return mock.Object;
    }

    #region CheckAsync Tests

    [Fact]
    public async Task CheckAsync_WhenTheStatusIsValid_ReturnsNull()
    {
        await using var host = new CwtTestHost();
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            2,
            [TokenStatuses.Valid, TokenStatuses.Invalid],
            CancellationToken.None
        );
        var check = new CwtTokenStatusCheck(
            CreateAnsweringResolver(listToken),
            StatusListTestTokens.ListParameters(host)
        );

        var result = await CheckAsync(host, ReferencingClaims(0), check, CancellationToken.None);

        Assert.Null(result);
    }

    [Theory]
    [InlineData(TokenStatuses.Invalid, CwtValidationFailureCodes.TokenRevoked)]
    [InlineData(TokenStatuses.Suspended, CwtValidationFailureCodes.TokenSuspended)]
    [InlineData((byte)3, CwtValidationFailureCodes.TokenStatusRefused)]
    public async Task CheckAsync_WhenTheStatusIsNotAccepted_FailsWithTheCodeOfTheStatus(
        byte status,
        string expectedCode
    )
    {
        await using var host = new CwtTestHost();
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            2,
            [TokenStatuses.Valid, status],
            CancellationToken.None
        );
        var check = new CwtTokenStatusCheck(
            CreateAnsweringResolver(listToken),
            StatusListTestTokens.ListParameters(host)
        );

        var result = await CheckAsync(host, ReferencingClaims(1), check, CancellationToken.None);

        Assert.NotNull(result);
        Assert.False(result.IsValid);
        Assert.Equal(expectedCode, result.FailureCode);
        Assert.Null(result.Exception);
    }

    [Fact]
    public async Task CheckAsync_WhenTheCheckAcceptsTheStatus_ReturnsNull()
    {
        await using var host = new CwtTestHost();
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            2,
            [TokenStatuses.Suspended],
            CancellationToken.None
        );
        var check = new CwtTokenStatusCheck(
            CreateAnsweringResolver(listToken),
            StatusListTestTokens.ListParameters(host)
        )
        {
            AcceptedStatuses = [TokenStatuses.Valid, TokenStatuses.Suspended],
        };

        var result = await CheckAsync(host, ReferencingClaims(0), check, CancellationToken.None);

        Assert.Null(result);
    }

    [Fact]
    public async Task CheckAsync_WhenTheTokenHasNoStatusClaim_FailsWithInvalidStatusReference()
    {
        await using var host = new CwtTestHost();
        var check = new CwtTokenStatusCheck(
            CreateResolver().Object,
            StatusListTestTokens.ListParameters(host)
        );

        var result = await CheckAsync(host, Claims(null), check, CancellationToken.None);

        Assert.NotNull(result);
        Assert.Equal(CwtValidationFailureCodes.InvalidStatusReference, result.FailureCode);
    }

    [Theory]
    [InlineData("01")]
    [InlineData("A0")]
    [InlineData("A10100")]
    [InlineData("A16B7374617475735F6C697374A26369647820637572696175")]
    [InlineData("A16B7374617475735F6C697374A2636964781BFFFFFFFFFFFFFFFF637572696175")]
    [InlineData("A16B7374617475735F6C697374A16369647800")]
    [InlineData("A16B7374617475735F6C697374A263696478006375726960")]
    [InlineData("A16B7374617475735F6C697374A263696478006375726941FF")]
    public async Task CheckAsync_WhenTheReferenceIsMalformed_FailsWithInvalidStatusReference(
        string statusClaimHex
    )
    {
        await using var host = new CwtTestHost();
        var check = new CwtTokenStatusCheck(
            CreateResolver().Object,
            StatusListTestTokens.ListParameters(host)
        );
        var claims = Claims(CoseValue.FromEncodedValue(CwtTestHost.Hex(statusClaimHex)));

        var result = await CheckAsync(host, claims, check, CancellationToken.None);

        Assert.NotNull(result);
        Assert.Equal(CwtValidationFailureCodes.InvalidStatusReference, result.FailureCode);
    }

    [Fact]
    public async Task CheckAsync_WhenTheResolverThrows_FailsWithStatusListUnavailableAndKeepsTheException()
    {
        await using var host = new CwtTestHost();
        var thrown = new HttpRequestException();
        var check = new CwtTokenStatusCheck(
            CreateFailingResolver(thrown),
            StatusListTestTokens.ListParameters(host)
        );

        var result = await CheckAsync(host, ReferencingClaims(0), check, CancellationToken.None);

        Assert.NotNull(result);
        Assert.Equal(CwtValidationFailureCodes.StatusListUnavailable, result.FailureCode);
        Assert.Same(thrown, result.Exception);
    }

    [Fact]
    public async Task CheckAsync_WhenTheCallerCancels_ThrowsOperationCanceledException()
    {
        await using var host = new CwtTestHost();
        using var source = new CancellationTokenSource();
        await source.CancelAsync();
        var check = new CwtTokenStatusCheck(
            CreateFailingResolver(new OperationCanceledException(source.Token)),
            StatusListTestTokens.ListParameters(host)
        );

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await CheckAsync(host, ReferencingClaims(0), check, source.Token)
        );
    }

    [Fact]
    public async Task CheckAsync_WhenTheResolverAnswersNothing_FailsWithStatusListUnavailable()
    {
        await using var host = new CwtTestHost();
        var check = new CwtTokenStatusCheck(
            CreateAnsweringResolver([]),
            StatusListTestTokens.ListParameters(host)
        );

        var result = await CheckAsync(host, ReferencingClaims(0), check, CancellationToken.None);

        Assert.NotNull(result);
        Assert.Equal(CwtValidationFailureCodes.StatusListUnavailable, result.FailureCode);
        Assert.Null(result.Exception);
    }

    [Fact]
    public async Task CheckAsync_WhenTheListIsSignedByAnotherKey_FailsWithStatusListRejected()
    {
        await using var host = new CwtTestHost();
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            1,
            [TokenStatuses.Valid],
            CancellationToken.None
        );
        var otherPublicKey = host.KeyFactory.CreateEccPublicKey(new KeyMetadata(), otherKey);
        var listParameters = StatusListTestTokens.ListParameters([otherPublicKey]);
        var check = new CwtTokenStatusCheck(CreateAnsweringResolver(listToken), listParameters);

        var result = await CheckAsync(host, ReferencingClaims(0), check, CancellationToken.None);

        Assert.NotNull(result);
        Assert.Equal(CwtValidationFailureCodes.StatusListRejected, result.FailureCode);
        var exception = Assert.IsType<StatusListException>(result.Exception);
        Assert.Equal(CoseFailureCodes.InvalidSignature, exception.FailureCode);
    }

    [Theory]
    [InlineData(7, null)]
    [InlineData(8, CwtValidationFailureCodes.StatusIndexOutOfRange)]
    public async Task CheckAsync_WhenTheIndexIsAtTheEndOfTheList_FailsOnlyPastIt(
        long index,
        string? expectedCode
    )
    {
        await using var host = new CwtTestHost();
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            1,
            [TokenStatuses.Valid],
            CancellationToken.None
        );
        var check = new CwtTokenStatusCheck(
            CreateAnsweringResolver(listToken),
            StatusListTestTokens.ListParameters(host)
        );

        var result = await CheckAsync(
            host,
            ReferencingClaims(index),
            check,
            CancellationToken.None
        );

        Assert.Equal(expectedCode, result?.FailureCode);
    }

    [Theory]
    [InlineData(
        "A16B7374617475735F6C697374A3636964780063757269782468747470733A2F2F6973737565722E6578616D706C652F7374617475736C697374732F316365787401"
    )]
    [InlineData(
        "A263657874016B7374617475735F6C697374A2636964780063757269782468747470733A2F2F6973737565722E6578616D706C652F7374617475736C697374732F31"
    )]
    public async Task CheckAsync_WhenTheReferenceHasAnotherMember_ReturnsNull(string statusClaimHex)
    {
        await using var host = new CwtTestHost();
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            1,
            [TokenStatuses.Valid],
            CancellationToken.None
        );
        var check = new CwtTokenStatusCheck(
            CreateAnsweringResolver(listToken),
            StatusListTestTokens.ListParameters(host)
        );
        var claims = Claims(CoseValue.FromEncodedValue(CwtTestHost.Hex(statusClaimHex)));

        var result = await CheckAsync(host, claims, check, CancellationToken.None);

        Assert.Null(result);
    }

    [Fact]
    public async Task CheckAsync_WhenTheListExceedsTheCheckLimit_FailsWithStatusListRejected()
    {
        await using var host = new CwtTestHost();
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            8,
            [TokenStatuses.Valid, TokenStatuses.Valid],
            CancellationToken.None
        );
        var check = new CwtTokenStatusCheck(
            CreateAnsweringResolver(listToken),
            StatusListTestTokens.ListParameters(host)
        )
        {
            MaxDecompressedSizeBytes = 1,
        };

        var result = await CheckAsync(host, ReferencingClaims(0), check, CancellationToken.None);

        Assert.NotNull(result);
        Assert.Equal(CwtValidationFailureCodes.StatusListRejected, result.FailureCode);
        var exception = Assert.IsType<StatusListException>(result.Exception);
        Assert.Equal(CwtValidationFailureCodes.StatusListTooLarge, exception.FailureCode);
    }

    [Fact]
    public async Task CheckAsync_WhenTheIndexIsPastTheList_FailsWithAFixedReason()
    {
        await using var host = new CwtTestHost();
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            1,
            [TokenStatuses.Valid],
            CancellationToken.None
        );
        var check = new CwtTokenStatusCheck(
            CreateAnsweringResolver(listToken),
            StatusListTestTokens.ListParameters(host)
        );

        var result = await CheckAsync(host, ReferencingClaims(8), check, CancellationToken.None);

        Assert.NotNull(result);
        Assert.Equal(
            "The token's status index is past the end of its status list.",
            result.FailureReason
        );
    }

    #endregion
}
