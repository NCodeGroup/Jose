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
}
