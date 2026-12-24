// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jwt.Claims;

namespace NCode.Jwt.Tests.Claims;

public sealed class JwtPayloadExtensionsTests
{
    #region GetAudiences Tests

    [Theory]
    [InlineData("""{"aud":"api"}""", new[] { "api" })]
    [InlineData("""{"aud":["api","admin"]}""", new[] { "api", "admin" })]
    [InlineData("""{"aud":["api",1,"",null,"admin"]}""", new[] { "api", "admin" })]
    [InlineData("""{"aud":""}""", new string[0])]
    [InlineData("""{"aud":[]}""", new string[0])]
    [InlineData("""{"aud":1}""", new string[0])]
    [InlineData("""{"aud":{"x":"api"}}""", new string[0])]
    [InlineData("""{}""", new string[0])]
    [InlineData("""["api"]""", new string[0])]
    public void GetAudiences_ReadsAStringOrAnArray(string json, string[] expected)
    {
        var payload = JsonElement.Parse(json);

        var audiences = payload.GetAudiences();

        Assert.Equal(expected, audiences);
    }

    #endregion

    #region GetScopes Tests

    [Theory]
    [InlineData("""{"scope":"openid  orders.read"}""", new[] { "openid", "orders.read" })]
    [InlineData("""{"scope":["openid","orders.read"]}""", new[] { "openid", "orders.read" })]
    [InlineData("""{"scope":["openid",true,""]}""", new[] { "openid" })]
    [InlineData("""{"scope":""}""", new string[0])]
    [InlineData("""{"scope":1}""", new string[0])]
    [InlineData("""{"scope":null}""", new string[0])]
    [InlineData("""{}""", new string[0])]
    [InlineData("\"openid\"", new string[0])]
    public void GetScopes_ReadsASpaceSeparatedStringOrAnArray(string json, string[] expected)
    {
        var payload = JsonElement.Parse(json);

        var scopes = payload.GetScopes();

        Assert.Equal(expected, scopes);
    }

    #endregion

    #region GetConfirmationJwkThumbprint Tests

    [Fact]
    public void GetConfirmationJwkThumbprint_WhenCnfHoldsAStringJkt_ReturnsIt()
    {
        var payload = JsonElement.Parse("""{"sub":"alice","cnf":{"jkt":"abc-123_x"}}""");

        var thumbprint = payload.GetConfirmationJwkThumbprint();

        Assert.Equal("abc-123_x", thumbprint);
    }

    [Theory]
    [InlineData("""{"sub":"alice"}""")]
    [InlineData("""{"cnf":"abc"}""")]
    [InlineData("""{"cnf":["abc"]}""")]
    [InlineData("""{"cnf":{}}""")]
    [InlineData("""{"cnf":{"jkt":42}}""")]
    [InlineData("""{"cnf":{"jkt":null}}""")]
    [InlineData("""{"cnf":{"jwk":{"kty":"EC"}}}""")]
    [InlineData("""["cnf"]""")]
    public void GetConfirmationJwkThumbprint_WhenNoStringJkt_ReturnsNull(string json)
    {
        var payload = JsonElement.Parse(json);

        var thumbprint = payload.GetConfirmationJwkThumbprint();

        Assert.Null(thumbprint);
    }

    #endregion
}
