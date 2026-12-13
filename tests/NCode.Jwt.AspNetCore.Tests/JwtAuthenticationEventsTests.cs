// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore.Tests;

public class JwtAuthenticationEventsTests
{
    private static AuthenticationScheme Scheme { get; } =
        new(
            JwtAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(PolicySchemeHandler)
        );

    private static CancellationToken Cancelled { get; } = new(canceled: true);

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

    [Fact]
    public async Task MessageReceivedAsync_WhenTheTokenIsCancelled_PassesItToTheEvent()
    {
        var seenCancelled = false;
        var events = new JwtAuthenticationEvents
        {
            OnMessageReceived = (_, cancellationToken) =>
            {
                seenCancelled = cancellationToken.IsCancellationRequested;
                return ValueTask.CompletedTask;
            },
        };
        var context = new JwtMessageReceivedContext(
            new DefaultHttpContext(),
            Scheme,
            new JwtAuthenticationOptions()
        );

        await events.MessageReceivedAsync(context, Cancelled);

        Assert.True(seenCancelled);
    }

    #endregion

    #region TokenValidatedAsync Tests

    [Fact]
    public async Task TokenValidatedAsync_WhenOnTokenValidatedIsSet_RunsIt()
    {
        var events = new JwtAuthenticationEvents
        {
            OnTokenValidated = (context, _) =>
            {
                context.NoResult();
                return ValueTask.CompletedTask;
            },
        };
        var context = new JwtTokenValidatedContext(
            new DefaultHttpContext(),
            Scheme,
            new JwtAuthenticationOptions(),
            TestValidationResult.CreateRefused()
        );

        await events.TokenValidatedAsync(context, CancellationToken.None);

        Assert.NotNull(context.Result);
        Assert.True(context.Result.None);
    }

    [Fact]
    public async Task TokenValidatedAsync_WhenTheTokenIsCancelled_PassesItToTheEvent()
    {
        var seenCancelled = false;
        var events = new JwtAuthenticationEvents
        {
            OnTokenValidated = (_, cancellationToken) =>
            {
                seenCancelled = cancellationToken.IsCancellationRequested;
                return ValueTask.CompletedTask;
            },
        };
        var context = new JwtTokenValidatedContext(
            new DefaultHttpContext(),
            Scheme,
            new JwtAuthenticationOptions(),
            TestValidationResult.CreateRefused()
        );

        await events.TokenValidatedAsync(context, Cancelled);

        Assert.True(seenCancelled);
    }

    #endregion

    #region AuthenticationFailedAsync Tests

    [Fact]
    public async Task AuthenticationFailedAsync_WhenOnAuthenticationFailedIsSet_RunsIt()
    {
        JwtValidationResult? seen = null;
        var result = TestValidationResult.CreateRefused();
        var events = new JwtAuthenticationEvents
        {
            OnAuthenticationFailed = (context, _) =>
            {
                seen = context.ValidationResult;
                return ValueTask.CompletedTask;
            },
        };
        var context = new JwtAuthenticationFailedContext(
            new DefaultHttpContext(),
            Scheme,
            new JwtAuthenticationOptions(),
            result
        );

        await events.AuthenticationFailedAsync(context, CancellationToken.None);

        Assert.Same(result, seen);
    }

    [Fact]
    public async Task AuthenticationFailedAsync_WhenTheTokenIsCancelled_PassesItToTheEvent()
    {
        var seenCancelled = false;
        var events = new JwtAuthenticationEvents
        {
            OnAuthenticationFailed = (_, cancellationToken) =>
            {
                seenCancelled = cancellationToken.IsCancellationRequested;
                return ValueTask.CompletedTask;
            },
        };
        var context = new JwtAuthenticationFailedContext(
            new DefaultHttpContext(),
            Scheme,
            new JwtAuthenticationOptions(),
            TestValidationResult.CreateRefused()
        );

        await events.AuthenticationFailedAsync(context, Cancelled);

        Assert.True(seenCancelled);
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

    [Fact]
    public async Task ChallengeAsync_WhenTheTokenIsCancelled_PassesItToTheEvent()
    {
        var seenCancelled = false;
        var events = new JwtAuthenticationEvents
        {
            OnChallenge = (_, cancellationToken) =>
            {
                seenCancelled = cancellationToken.IsCancellationRequested;
                return ValueTask.CompletedTask;
            },
        };
        var context = new JwtChallengeContext(
            new DefaultHttpContext(),
            Scheme,
            new JwtAuthenticationOptions(),
            new AuthenticationProperties()
        );

        await events.ChallengeAsync(context, Cancelled);

        Assert.True(seenCancelled);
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

    [Fact]
    public async Task ForbiddenAsync_WhenTheTokenIsCancelled_PassesItToTheEvent()
    {
        var seenCancelled = false;
        var events = new JwtAuthenticationEvents
        {
            OnForbidden = (_, cancellationToken) =>
            {
                seenCancelled = cancellationToken.IsCancellationRequested;
                return ValueTask.CompletedTask;
            },
        };
        var context = new JwtForbiddenContext(
            new DefaultHttpContext(),
            Scheme,
            new JwtAuthenticationOptions(),
            new AuthenticationProperties()
        );

        await events.ForbiddenAsync(context, Cancelled);

        Assert.True(seenCancelled);
    }

    #endregion
}
