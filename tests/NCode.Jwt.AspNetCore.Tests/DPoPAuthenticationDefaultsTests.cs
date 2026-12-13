// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.AspNetCore.Tests;

public class DPoPAuthenticationDefaultsTests
{
    #region AuthenticationScheme Tests

    [Fact]
    public void AuthenticationScheme_WhenRead_IsDPoP()
    {
        Assert.Equal("DPoP", DPoPAuthenticationDefaults.AuthenticationScheme);
    }

    #endregion
}
