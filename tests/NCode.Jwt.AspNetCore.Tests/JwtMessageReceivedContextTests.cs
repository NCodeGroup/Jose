// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace NCode.Jwt.AspNetCore.Tests;

public class JwtMessageReceivedContextTests
{
    private static JwtMessageReceivedContext CreateContext()
    {
        var scheme = new AuthenticationScheme(
            JwtAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(PolicySchemeHandler)
        );
        return new JwtMessageReceivedContext(
            new DefaultHttpContext(),
            scheme,
            new JwtAuthenticationOptions()
        );
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenCreated_HasNoTokenAndNoResult()
    {
        var context = CreateContext();

        Assert.Null(context.Token);
        Assert.Null(context.Result);
    }

    #endregion

    #region NoResult Tests

    [Fact]
    public void NoResult_WhenCalled_EndsWithNoResult()
    {
        var context = CreateContext();

        context.NoResult();

        Assert.NotNull(context.Result);
        Assert.True(context.Result.None);
    }

    #endregion

    #region Fail Tests

    [Fact]
    public void Fail_WhenCalled_EndsWithTheFailure()
    {
        var context = CreateContext();
        var failure = new InvalidOperationException("failed");

        context.Fail(failure);

        Assert.NotNull(context.Result);
        Assert.False(context.Result.Succeeded);
        Assert.Same(failure, context.Result.Failure);
    }

    #endregion
}
