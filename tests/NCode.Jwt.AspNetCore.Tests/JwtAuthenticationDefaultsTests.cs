// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.AspNetCore.Tests;

public class JwtAuthenticationDefaultsTests
{
    #region AuthenticationScheme Tests

    [Fact]
    public void AuthenticationScheme_WhenRead_IsBearer()
    {
        Assert.Equal("Bearer", JwtAuthenticationDefaults.AuthenticationScheme);
    }

    #endregion
}
