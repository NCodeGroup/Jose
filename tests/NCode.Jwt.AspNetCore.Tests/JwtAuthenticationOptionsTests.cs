// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;

namespace NCode.Jwt.AspNetCore.Tests;

public class JwtAuthenticationOptionsTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenCreated_DoesNotSaveTheToken()
    {
        var options = new JwtAuthenticationOptions();

        Assert.False(options.SaveToken);
    }

    #endregion

    #region Events Property Tests

    [Fact]
    public void Events_WhenCreated_IsAJwtAuthenticationEvents()
    {
        var options = new JwtAuthenticationOptions();

        Assert.IsType<JwtAuthenticationEvents>(options.Events);
    }

    [Fact]
    public void Events_WhenSet_IsTheBaseTypesEvents()
    {
        var options = new JwtAuthenticationOptions();
        var events = new JwtAuthenticationEvents();

        options.Events = events;

        Assert.Same(events, ((AuthenticationSchemeOptions)options).Events);
    }

    [Fact]
    public void Events_WhenTheBaseTypesEventsAreAnotherType_Throws()
    {
        var options = new JwtAuthenticationOptions();
        ((AuthenticationSchemeOptions)options).Events = new object();

        var exception = Assert.Throws<InvalidOperationException>(() => options.Events);

        Assert.Equal(
            "The events of a JWT authentication scheme are a JwtAuthenticationEvents.",
            exception.Message
        );
    }

    #endregion
}
