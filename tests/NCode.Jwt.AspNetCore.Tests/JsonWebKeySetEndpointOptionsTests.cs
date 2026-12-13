// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.AspNetCore.Tests;

public class JsonWebKeySetEndpointOptionsTests
{
    #region KeyCollectionProvider Property Tests

    [Fact]
    public void KeyCollectionProvider_WhenCreated_IsNull()
    {
        var options = new JsonWebKeySetEndpointOptions();

        Assert.Null(options.KeyCollectionProvider);
    }

    #endregion

    #region CacheMaxAge Property Tests

    [Fact]
    public void CacheMaxAge_WhenCreated_IsOneHour()
    {
        var options = new JsonWebKeySetEndpointOptions();

        Assert.Equal(TimeSpan.FromHours(1), options.CacheMaxAge);
    }

    #endregion
}
