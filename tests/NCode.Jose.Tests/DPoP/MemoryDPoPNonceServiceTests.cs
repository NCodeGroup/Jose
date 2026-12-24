// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.DPoP;

namespace NCode.Jose.Tests.DPoP;

// See ADR-1631.
public class MemoryDPoPNonceServiceTests
{
    private static TimeSpan RotationPeriod { get; } = TimeSpan.FromMinutes(1);

    private FakeTimeProvider TimeProvider { get; } =
        new(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));

    private MemoryDPoPNonceService CreateService()
    {
        var options = Options.Create(new DPoPNonceOptions { RotationPeriod = RotationPeriod });
        return new MemoryDPoPNonceService(TimeProvider, options);
    }

    #region IssueNonceAsync Tests

    [Fact]
    public async Task IssueNonceAsync_WhenCalled_Returns22Base64UrlCharacters()
    {
        var service = CreateService();

        var nonce = await service.IssueNonceAsync(CancellationToken.None);

        Assert.Matches(@"^[A-Za-z0-9_-]{22}\z", nonce);
    }

    [Fact]
    public async Task IssueNonceAsync_WhenTwoServicesStart_ReturnsDifferentNonces()
    {
        var first = CreateService();
        var second = CreateService();

        var firstNonce = await first.IssueNonceAsync(CancellationToken.None);
        var secondNonce = await second.IssueNonceAsync(CancellationToken.None);

        Assert.NotEqual(firstNonce, secondNonce);
    }

    [Fact]
    public async Task IssueNonceAsync_WhenThePeriodHasNotPassed_ReturnsTheSameNonce()
    {
        var service = CreateService();
        var first = await service.IssueNonceAsync(CancellationToken.None);
        TimeProvider.Advance(RotationPeriod);

        var second = await service.IssueNonceAsync(CancellationToken.None);

        Assert.Equal(first, second);
    }

    [Fact]
    public async Task IssueNonceAsync_WhenThePeriodHasPassed_ReturnsANewNonce()
    {
        var service = CreateService();
        var first = await service.IssueNonceAsync(CancellationToken.None);
        TimeProvider.Advance(RotationPeriod + TimeSpan.FromSeconds(1));

        var second = await service.IssueNonceAsync(CancellationToken.None);

        Assert.NotEqual(first, second);
    }

    [Fact]
    public async Task IssueNonceAsync_WhenCancelled_Throws()
    {
        var service = CreateService();

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await service.IssueNonceAsync(new CancellationToken(canceled: true))
        );
    }

    #endregion

    #region ValidateNonceAsync Tests

    [Fact]
    public async Task ValidateNonceAsync_WhenTheNonceIsCurrent_AcceptsItWithoutANextNonce()
    {
        var service = CreateService();
        var nonce = await service.IssueNonceAsync(CancellationToken.None);

        var result = await service.ValidateNonceAsync(nonce, CancellationToken.None);

        Assert.True(result.IsValid);
        Assert.Null(result.NextNonce);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("unknown-nonce")]
    public async Task ValidateNonceAsync_WhenTheNonceIsMissingOrUnknown_RefusesItWithTheCurrentNonce(
        string? nonce
    )
    {
        var service = CreateService();
        var current = await service.IssueNonceAsync(CancellationToken.None);

        var result = await service.ValidateNonceAsync(nonce, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(current, result.NextNonce);
    }

    [Fact]
    public async Task ValidateNonceAsync_WhenTheNonceIsThePreviousOne_AcceptsItWithTheCurrentNonce()
    {
        var service = CreateService();
        var first = await service.IssueNonceAsync(CancellationToken.None);
        TimeProvider.Advance(RotationPeriod + TimeSpan.FromSeconds(1));

        var result = await service.ValidateNonceAsync(first, CancellationToken.None);

        var current = await service.IssueNonceAsync(CancellationToken.None);
        Assert.True(result.IsValid);
        Assert.Equal(current, result.NextNonce);
        Assert.NotEqual(first, current);
    }

    [Fact]
    public async Task ValidateNonceAsync_WhenThePreviousNonceIsTwiceThePeriodOld_RefusesIt()
    {
        var service = CreateService();
        var first = await service.IssueNonceAsync(CancellationToken.None);
        TimeProvider.Advance(RotationPeriod + TimeSpan.FromSeconds(1));
        var second = await service.IssueNonceAsync(CancellationToken.None);
        TimeProvider.Advance(RotationPeriod - TimeSpan.FromSeconds(1));

        var result = await service.ValidateNonceAsync(first, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(second, result.NextNonce);
    }

    [Fact]
    public async Task ValidateNonceAsync_WhenCancelled_Throws()
    {
        var service = CreateService();

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await service.ValidateNonceAsync("nonce", new CancellationToken(canceled: true))
        );
    }

    #endregion

    #region Partitioned Nonce Tests

    [Fact]
    public async Task IssueNonceAsync_WhenTwoPartitionsAsk_ReturnsDifferentNonces()
    {
        var service = CreateService();

        var first = await service.IssueNonceAsync("tenant-a", CancellationToken.None);
        var second = await service.IssueNonceAsync("tenant-b", CancellationToken.None);

        Assert.NotEqual(first, second);
    }

    [Fact]
    public async Task ValidateNonceAsync_WhenTheNonceIsAnotherPartitions_Fails()
    {
        var service = CreateService();
        var nonce = await service.IssueNonceAsync("tenant-a", CancellationToken.None);

        var result = await service.ValidateNonceAsync("tenant-b", nonce, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.NotEqual(nonce, result.NextNonce);
    }

    [Fact]
    public async Task ValidateNonceAsync_WhenTheNonceIsThePartitions_Succeeds()
    {
        var service = CreateService();
        var nonce = await service.IssueNonceAsync("tenant-a", CancellationToken.None);

        var result = await service.ValidateNonceAsync("tenant-a", nonce, CancellationToken.None);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task IssueNonceAsync_WhenThePartitionIsEmpty_ReturnsTheUnpartitionedNonce()
    {
        var service = CreateService();
        var unpartitioned = await service.IssueNonceAsync(CancellationToken.None);

        var nonce = await service.IssueNonceAsync(string.Empty, CancellationToken.None);

        Assert.Equal(unpartitioned, nonce);
    }

    [Fact]
    public async Task IssueNonceAsync_WhenThePartitionIsNull_ThrowsArgumentNullException()
    {
        var service = CreateService();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await service.IssueNonceAsync(null!, CancellationToken.None)
        );

        Assert.Equal("partition", exception.ParamName);
    }

    [Fact]
    public async Task ValidateNonceAsync_WhenThePartitionIsNull_ThrowsArgumentNullException()
    {
        var service = CreateService();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await service.ValidateNonceAsync(null!, "nonce", CancellationToken.None)
        );

        Assert.Equal("partition", exception.ParamName);
    }

    [Fact]
    public async Task ValidateNonceAsync_WhenOnePartitionRotates_KeepsItsPreviousNonceAndLeavesTheOtherAlone()
    {
        var service = CreateService();
        var firstA = await service.IssueNonceAsync("tenant-a", CancellationToken.None);
        TimeProvider.Advance(RotationPeriod + TimeSpan.FromSeconds(1));
        var currentB = await service.IssueNonceAsync("tenant-b", CancellationToken.None);

        var result = await service.ValidateNonceAsync("tenant-a", firstA, CancellationToken.None);
        var currentA = await service.IssueNonceAsync("tenant-a", CancellationToken.None);
        var resultB = await service.ValidateNonceAsync(
            "tenant-b",
            currentB,
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        Assert.Equal(currentA, result.NextNonce);
        Assert.NotEqual(firstA, currentA);
        Assert.True(resultB.IsValid);
        Assert.Null(resultB.NextNonce);
    }

    [Fact]
    public async Task IssueNonceAsync_WhenAServiceDoesNotPartition_ThrowsForAPartition()
    {
        IDPoPNonceService service = new UnpartitionedNonceService();

        await Assert.ThrowsAsync<NotSupportedException>(async () =>
            await service.IssueNonceAsync("tenant-a", CancellationToken.None)
        );
    }

    [Fact]
    public async Task ValidateNonceAsync_WhenAServiceDoesNotPartition_UsesItForTheEmptyPartition()
    {
        IDPoPNonceService service = new UnpartitionedNonceService();

        var result = await service.ValidateNonceAsync(
            string.Empty,
            "nonce-1",
            CancellationToken.None
        );

        Assert.True(result.IsValid);
    }

    private sealed class UnpartitionedNonceService : IDPoPNonceService
    {
        public ValueTask<string> IssueNonceAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult("nonce-1");

        public ValueTask<DPoPNonceValidationResult> ValidateNonceAsync(
            string? nonce,
            CancellationToken cancellationToken
        )
        {
            var result =
                nonce == "nonce-1"
                    ? DPoPNonceValidationResult.Success(null)
                    : DPoPNonceValidationResult.Fail("nonce-1");
            return ValueTask.FromResult(result);
        }
    }

    #endregion
}
