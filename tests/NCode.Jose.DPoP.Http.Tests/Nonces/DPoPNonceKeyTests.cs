// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.DPoP.Http.Nonces;

namespace NCode.Jose.DPoP.Http.Tests.Nonces;

/// <summary>
/// Provides unit tests for the <see cref="DPoPNonceKey"/> struct.
/// </summary>
public class DPoPNonceKeyTests
{
    #region Create Tests

    [Theory]
    [InlineData("https://api.example/orders?page=2#top", "https://api.example:443")]
    [InlineData("https://API.Example:443/orders", "https://api.example:443")]
    [InlineData("https://api.example:8443/orders", "https://api.example:8443")]
    [InlineData("http://api.example/orders", "http://api.example:80")]
    public void Create_WhenAnAbsoluteUri_KeepsItsSchemeHostAndPort(string requestUri, string origin)
    {
        var key = DPoPNonceKey.Create("orders", new Uri(requestUri));

        Assert.Equal(new DPoPNonceKey("orders", origin), key);
    }

    [Fact]
    public void Create_WhenTheSchemesDiffer_ReturnsDifferentKeys()
    {
        var secure = DPoPNonceKey.Create("orders", new Uri("https://api.example/orders"));
        var plain = DPoPNonceKey.Create("orders", new Uri("http://api.example/orders"));

        Assert.NotEqual(secure, plain);
    }

    #endregion

    #region Create Argument Tests

    [Fact]
    public void Create_WhenTheUriIsRelative_Throws()
    {
        var requestUri = new Uri("/orders", UriKind.Relative);

        var exception = Assert.Throws<ArgumentException>(() =>
            DPoPNonceKey.Create("orders", requestUri)
        );

        Assert.Equal("requestUri", exception.ParamName);
    }

    [Fact]
    public void Create_WhenTheClientNameIsNull_Throws()
    {
        var requestUri = new Uri("https://api.example/orders");

        var exception = Assert.Throws<ArgumentNullException>(() =>
            DPoPNonceKey.Create(null!, requestUri)
        );

        Assert.Equal("clientName", exception.ParamName);
    }

    #endregion
}
