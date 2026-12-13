// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;

namespace NCode.Jwt.AspNetCore.Tests.Authentication;

public class JwtAuthenticationHandlerTests
{
    #region HandleAuthenticateAsync Tests

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenIsValid_ReachesTheEndpointWithItsClaims()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("alice", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenSaveTokenIsSet_KeepsTheToken()
    {
        await using var host = await BearerTestHost.StartAsync(
            options => options.SaveToken = true,
            CancellationToken.None
        );
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/token", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(token, await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenSaveTokenIsNotSet_KeepsNoToken()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/token", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("none", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    #endregion
}
