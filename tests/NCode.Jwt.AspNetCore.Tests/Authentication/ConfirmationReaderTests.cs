// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jwt.AspNetCore.Authentication;

namespace NCode.Jwt.AspNetCore.Tests.Authentication;

public class ConfirmationReaderTests
{
    #region ReadJwkThumbprint Tests

    [Fact]
    public void ReadJwkThumbprint_WhenCnfHoldsAStringJkt_ReturnsIt()
    {
        var payload = JsonElement.Parse("""{"sub":"alice","cnf":{"jkt":"abc-123_x"}}""");

        var thumbprint = ConfirmationReader.ReadJwkThumbprint(payload);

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
    public void ReadJwkThumbprint_WhenNoStringJkt_ReturnsNull(string json)
    {
        var payload = JsonElement.Parse(json);

        var thumbprint = ConfirmationReader.ReadJwkThumbprint(payload);

        Assert.Null(thumbprint);
    }

    #endregion
}
