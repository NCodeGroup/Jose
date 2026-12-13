// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.Tests.Transport;

/// <summary>
/// Provides unit tests for the <see cref="DiscoveryAddress"/> class.
/// </summary>
public class DiscoveryAddressTests
{
    #region TryParse Tests

    [Theory]
    [InlineData("https://issuer.example/jwks")]
    [InlineData("HTTPS://Issuer.Example/jwks")]
    [InlineData("https://issuer.example:8443/.well-known/jwks.json?tenant=1")]
    [InlineData("https://issuer.example")]
    public void TryParse_WhenTheAddressIsAbsoluteHttps_ReturnsTrue(string value)
    {
        var result = DiscoveryAddress.TryParse(value, out var address);

        Assert.True(result);
        Assert.NotNull(address);
        Assert.Equal(value, address.OriginalString);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("http://issuer.example/jwks")]
    [InlineData("/jwks")]
    [InlineData("issuer.example/jwks")]
    [InlineData("file:///c:/jwks.json")]
    [InlineData("https://user:secret@issuer.example/jwks")]
    [InlineData("https://@issuer.example/jwks")]
    [InlineData("https://issuer.example/jwks#")]
    [InlineData("https://issuer.example/jwks#keys")]
    [InlineData("https://issuer.example\\@other.example/jwks")]
    [InlineData(" https://issuer.example/jwks")]
    [InlineData("https://issuer.example/jwks ")]
    [InlineData("https:///jwks")]
    public void TryParse_WhenTheAddressIsNotAcceptable_ReturnsFalse(string? value)
    {
        var result = DiscoveryAddress.TryParse(value, out var address);

        Assert.False(result);
        Assert.Null(address);
    }

    #endregion

    #region Redact Tests

    [Fact]
    public void Redact_WhenTheAddressHasAQuery_WritesItWithout()
    {
        var address = new Uri("https://issuer.example:8443/tenant/jwks?code=secret");

        var result = DiscoveryAddress.Redact(address);

        Assert.Equal("https://issuer.example:8443/tenant/jwks", result);
    }

    #endregion
}
