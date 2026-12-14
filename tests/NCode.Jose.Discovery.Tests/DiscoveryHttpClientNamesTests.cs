// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Provides unit tests for the <see cref="DiscoveryHttpClientNames"/> class.
/// </summary>
public class DiscoveryHttpClientNamesTests
{
    #region Default Tests

    [Fact]
    public void Default_WhenRead_IsThePackageName()
    {
        Assert.Equal("NCode.Jose.Discovery", DiscoveryHttpClientNames.Default);
    }

    #endregion

    #region PrivateNetwork Tests

    [Fact]
    public void PrivateNetwork_WhenRead_IsThePackageNameWithItsSuffix()
    {
        Assert.Equal(
            "NCode.Jose.Discovery.PrivateNetwork",
            DiscoveryHttpClientNames.PrivateNetwork
        );
    }

    #endregion

    #region StatusList Tests

    [Fact]
    public void StatusList_WhenRead_IsThePackageNameWithItsSuffix()
    {
        Assert.Equal("NCode.Jose.Discovery.StatusList", DiscoveryHttpClientNames.StatusList);
    }

    #endregion
}
