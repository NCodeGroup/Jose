// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.Tests.Transport;

/// <summary>
/// Provides unit tests for the <see cref="DiscoveryPrimaryHandler"/> class.
/// </summary>
public class DiscoveryPrimaryHandlerTests
{
    #region Create Tests

    [Fact]
    public void Create_WhenCalled_SetsTheFourSettings()
    {
        using var handler = DiscoveryPrimaryHandler.Create(allowPrivateNetwork: false);

        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseProxy);
        Assert.False(handler.UseCookies);
        Assert.Equal(DecompressionMethods.All, handler.AutomaticDecompression);
        Assert.NotNull(handler.ConnectCallback);
    }

    [Fact]
    public async Task Create_WhenTheAddressIsPrivateAndNotAllowed_FailsTheRequestAroundTheRefusal()
    {
        using var handler = DiscoveryPrimaryHandler.Create(allowPrivateNetwork: false);
        using var client = new HttpClient(handler);

        var exception = await Assert.ThrowsAsync<HttpRequestException>(async () =>
            await client.GetAsync("https://127.0.0.1/jwks", CancellationToken.None)
        );

        var inner = Assert.IsType<DiscoveryException>(exception.InnerException);
        Assert.Equal(DiscoveryFailureCodes.AddressRefused, inner.FailureCode);
    }

    [Fact]
    public async Task Create_WhenAnHttpAddressIsPrivateButNotLoopback_FailsTheRequestAroundTheRefusal()
    {
        using var handler = DiscoveryPrimaryHandler.Create(allowPrivateNetwork: true);
        using var client = new HttpClient(handler);

        var exception = await Assert.ThrowsAsync<HttpRequestException>(async () =>
            await client.GetAsync("http://10.0.0.1/jwks", CancellationToken.None)
        );

        var inner = Assert.IsType<DiscoveryException>(exception.InnerException);
        Assert.Equal(DiscoveryFailureCodes.AddressRefused, inner.FailureCode);
    }

    #endregion
}
