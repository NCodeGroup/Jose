// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using NCode.Jose.DPoP;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore.Tests;

public class DPoPAuthenticationEventsTests
{
    private static AuthenticationScheme Scheme { get; } =
        new(
            DPoPAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(PolicySchemeHandler)
        );

    private static CancellationToken Cancelled { get; } = new(canceled: true);

    private static DPoPRequestValidationResult RefusedProof { get; } =
        DPoPRequestValidationResult.Fail(
            DPoPValidationFailureCodes.InvalidProof,
            "The proof is refused.",
            null
        );

    #region TokenValidatedAsync Tests

    [Fact]
    public async Task TokenValidatedAsync_WhenOnTokenValidatedIsSet_RunsIt()
    {
        var events = new DPoPAuthenticationEvents
        {
            OnTokenValidated = (context, _) =>
            {
                context.NoResult();
                return ValueTask.CompletedTask;
            },
        };
        var context = new DPoPTokenValidatedContext(
            new DefaultHttpContext(),
            Scheme,
            new DPoPAuthenticationOptions(),
            TestValidationResult.CreateRefused(),
            RefusedProof
        );

        await events.TokenValidatedAsync(context, CancellationToken.None);

        Assert.NotNull(context.Result);
        Assert.True(context.Result.None);
    }

    [Fact]
    public async Task TokenValidatedAsync_WhenTheTokenIsCancelled_PassesItToTheEvent()
    {
        var seenCancelled = false;
        var events = new DPoPAuthenticationEvents
        {
            OnTokenValidated = (_, cancellationToken) =>
            {
                seenCancelled = cancellationToken.IsCancellationRequested;
                return ValueTask.CompletedTask;
            },
        };
        var context = new DPoPTokenValidatedContext(
            new DefaultHttpContext(),
            Scheme,
            new DPoPAuthenticationOptions(),
            TestValidationResult.CreateRefused(),
            RefusedProof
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
        var events = new DPoPAuthenticationEvents
        {
            OnAuthenticationFailed = (context, _) =>
            {
                seen = context.ValidationResult;
                return ValueTask.CompletedTask;
            },
        };
        var context = new DPoPAuthenticationFailedContext(
            new DefaultHttpContext(),
            Scheme,
            new DPoPAuthenticationOptions(),
            "invalid_token"
        )
        {
            ValidationResult = result,
        };

        await events.AuthenticationFailedAsync(context, CancellationToken.None);

        Assert.Same(result, seen);
    }

    [Fact]
    public async Task AuthenticationFailedAsync_WhenTheTokenIsCancelled_PassesItToTheEvent()
    {
        var seenCancelled = false;
        var events = new DPoPAuthenticationEvents
        {
            OnAuthenticationFailed = (_, cancellationToken) =>
            {
                seenCancelled = cancellationToken.IsCancellationRequested;
                return ValueTask.CompletedTask;
            },
        };
        var context = new DPoPAuthenticationFailedContext(
            new DefaultHttpContext(),
            Scheme,
            new DPoPAuthenticationOptions(),
            "invalid_token"
        );

        await events.AuthenticationFailedAsync(context, Cancelled);

        Assert.True(seenCancelled);
    }

    #endregion

    #region ChallengeAsync Tests

    [Fact]
    public async Task ChallengeAsync_WhenOnChallengeIsSet_RunsIt()
    {
        var events = new DPoPAuthenticationEvents
        {
            OnChallenge = (context, _) =>
            {
                context.HandleResponse();
                return ValueTask.CompletedTask;
            },
        };
        var context = new DPoPChallengeContext(
            new DefaultHttpContext(),
            Scheme,
            new DPoPAuthenticationOptions(),
            new AuthenticationProperties()
        );

        await events.ChallengeAsync(context, CancellationToken.None);

        Assert.True(context.Handled);
    }

    [Fact]
    public async Task ChallengeAsync_WhenTheTokenIsCancelled_PassesItToTheEvent()
    {
        var seenCancelled = false;
        var events = new DPoPAuthenticationEvents
        {
            OnChallenge = (_, cancellationToken) =>
            {
                seenCancelled = cancellationToken.IsCancellationRequested;
                return ValueTask.CompletedTask;
            },
        };
        var context = new DPoPChallengeContext(
            new DefaultHttpContext(),
            Scheme,
            new DPoPAuthenticationOptions(),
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
        var events = new DPoPAuthenticationEvents
        {
            OnForbidden = (context, _) =>
            {
                context.HandleResponse();
                return ValueTask.CompletedTask;
            },
        };
        var context = new DPoPForbiddenContext(
            new DefaultHttpContext(),
            Scheme,
            new DPoPAuthenticationOptions(),
            new AuthenticationProperties()
        );

        await events.ForbiddenAsync(context, CancellationToken.None);

        Assert.True(context.Handled);
    }

    [Fact]
    public async Task ForbiddenAsync_WhenTheTokenIsCancelled_PassesItToTheEvent()
    {
        var seenCancelled = false;
        var events = new DPoPAuthenticationEvents
        {
            OnForbidden = (_, cancellationToken) =>
            {
                seenCancelled = cancellationToken.IsCancellationRequested;
                return ValueTask.CompletedTask;
            },
        };
        var context = new DPoPForbiddenContext(
            new DefaultHttpContext(),
            Scheme,
            new DPoPAuthenticationOptions(),
            new AuthenticationProperties()
        );

        await events.ForbiddenAsync(context, Cancelled);

        Assert.True(seenCancelled);
    }

    #endregion
}
