// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace NCode.Jwt.AspNetCore.Tests;

public class JwtAuthenticationEventsTests
{
    private static AuthenticationScheme Scheme { get; } =
        new(
            JwtAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(PolicySchemeHandler)
        );

    #region MessageReceivedAsync Tests

    [Fact]
    public async Task MessageReceivedAsync_WhenOnMessageReceivedIsSet_RunsIt()
    {
        var events = new JwtAuthenticationEvents
        {
            OnMessageReceived = (context, _) =>
            {
                context.Token = "a.b.c";
                return ValueTask.CompletedTask;
            },
        };
        var context = new JwtMessageReceivedContext(
            new DefaultHttpContext(),
            Scheme,
            new JwtAuthenticationOptions()
        );

        await events.MessageReceivedAsync(context, CancellationToken.None);

        Assert.Equal("a.b.c", context.Token);
    }

    [Fact]
    public async Task MessageReceivedAsync_WhenNothingIsSet_ChangesNothing()
    {
        var events = new JwtAuthenticationEvents();
        var context = new JwtMessageReceivedContext(
            new DefaultHttpContext(),
            Scheme,
            new JwtAuthenticationOptions()
        );

        await events.MessageReceivedAsync(context, CancellationToken.None);

        Assert.Null(context.Token);
        Assert.Null(context.Result);
    }

    #endregion

    #region ChallengeAsync Tests

    [Fact]
    public async Task ChallengeAsync_WhenOnChallengeIsSet_RunsIt()
    {
        var events = new JwtAuthenticationEvents
        {
            OnChallenge = (context, _) =>
            {
                context.HandleResponse();
                return ValueTask.CompletedTask;
            },
        };
        var context = new JwtChallengeContext(
            new DefaultHttpContext(),
            Scheme,
            new JwtAuthenticationOptions(),
            new AuthenticationProperties()
        );

        await events.ChallengeAsync(context, CancellationToken.None);

        Assert.True(context.Handled);
    }

    #endregion

    #region ForbiddenAsync Tests

    [Fact]
    public async Task ForbiddenAsync_WhenOnForbiddenIsSet_RunsIt()
    {
        var events = new JwtAuthenticationEvents
        {
            OnForbidden = (context, _) =>
            {
                context.HandleResponse();
                return ValueTask.CompletedTask;
            },
        };
        var context = new JwtForbiddenContext(
            new DefaultHttpContext(),
            Scheme,
            new JwtAuthenticationOptions(),
            new AuthenticationProperties()
        );

        await events.ForbiddenAsync(context, CancellationToken.None);

        Assert.True(context.Handled);
    }

    #endregion
}
