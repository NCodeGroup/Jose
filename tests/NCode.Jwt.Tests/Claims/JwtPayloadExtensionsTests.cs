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
}
