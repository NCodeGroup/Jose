// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Sockets;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.Tests.Transport;

/// <summary>
/// Provides unit tests for the <see cref="DiscoveryConnectCallback"/> class.
/// </summary>
public class DiscoveryConnectCallbackTests
{
    #region ConnectAsync Tests

    [Fact]
    public async Task ConnectAsync_WhenTheAddressIsSpecialPurpose_ThrowsAddressRefusedEvenWithThePrivateNetwork()
    {
        var endPoint = new DnsEndPoint("169.254.169.254", 443);

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await DiscoveryConnectCallback.ConnectAsync(
                endPoint,
                allowPrivateNetwork: true,
                loopbackOnly: false,
                CancellationToken.None
            )
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.0.0.1")]
    public async Task ConnectAsync_WhenTheAddressIsPrivateAndNotAllowed_ThrowsAddressRefused(
        string host
    )
    {
        var endPoint = new DnsEndPoint(host, 443);

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await DiscoveryConnectCallback.ConnectAsync(
                endPoint,
                allowPrivateNetwork: false,
                loopbackOnly: false,
                CancellationToken.None
            )
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
        Assert.Contains(host, exception.Message);
    }

    [Fact]
    public async Task ConnectAsync_WhenLoopbackIsAllowed_ConnectsToTheListener()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var endPoint = new DnsEndPoint("127.0.0.1", port);

        var accepting = listener.AcceptSocketAsync();
        await using var stream = await DiscoveryConnectCallback.ConnectAsync(
            endPoint,
            allowPrivateNetwork: true,
            loopbackOnly: false,
            CancellationToken.None
        );
        using var accepted = await accepting;

        Assert.IsType<NetworkStream>(stream);
        Assert.True(accepted.Connected);
    }

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("192.168.1.1")]
    public async Task ConnectAsync_WhenOnlyLoopbackIsAllowedAndTheAddressIsPrivate_ThrowsAddressRefused(
        string host
    )
    {
        var endPoint = new DnsEndPoint(host, 80);

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await DiscoveryConnectCallback.ConnectAsync(
                endPoint,
                allowPrivateNetwork: true,
                loopbackOnly: true,
                CancellationToken.None
            )
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
    }

    [Fact]
    public async Task ConnectAsync_WhenOnlyLoopbackIsAllowed_ConnectsToTheLoopbackListener()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var endPoint = new DnsEndPoint("127.0.0.1", port);

        var accepting = listener.AcceptSocketAsync();
        await using var stream = await DiscoveryConnectCallback.ConnectAsync(
            endPoint,
            allowPrivateNetwork: true,
            loopbackOnly: true,
            CancellationToken.None
        );
        using var accepted = await accepting;

        Assert.IsType<NetworkStream>(stream);
        Assert.True(accepted.Connected);
    }

    #endregion
}
