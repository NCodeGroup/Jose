// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Profiles;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1641 decision 1.
public sealed class SecurityEventTypesTests
{
    #region BackChannelLogout Tests

    [Fact]
    public void BackChannelLogout_WhenRead_IsTheEventOfALogoutToken()
    {
        Assert.Equal(
            "http://schemas.openid.net/event/backchannel-logout",
            SecurityEventTypes.BackChannelLogout
        );
    }

    #endregion
}
