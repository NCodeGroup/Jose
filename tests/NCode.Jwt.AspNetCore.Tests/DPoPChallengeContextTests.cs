// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace NCode.Jwt.AspNetCore.Tests;

public class DPoPChallengeContextTests
{
    private static DPoPChallengeContext CreateContext()
    {
        var scheme = new AuthenticationScheme(
            DPoPAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(PolicySchemeHandler)
        );
        return new DPoPChallengeContext(
            new DefaultHttpContext(),
            scheme,
            new DPoPAuthenticationOptions(),
            new AuthenticationProperties()
        );
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenCreated_IsNotHandled()
    {
        var context = CreateContext();

        Assert.False(context.Handled);
    }

    [Fact]
    public void Constructor_WhenCreated_HasNoNonce()
    {
        var context = CreateContext();

        Assert.Null(context.Nonce);
    }

    #endregion

    #region HandleResponse Tests

    [Fact]
    public void HandleResponse_WhenCalled_MarksTheAnswerHandled()
    {
        var context = CreateContext();

        context.HandleResponse();

        Assert.True(context.Handled);
    }

    #endregion
}
