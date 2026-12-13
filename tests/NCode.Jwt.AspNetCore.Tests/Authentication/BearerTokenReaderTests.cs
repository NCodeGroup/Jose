// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Primitives;
using NCode.Jwt.AspNetCore.Authentication;

namespace NCode.Jwt.AspNetCore.Tests.Authentication;

public class BearerTokenReaderTests
{
    #region Read Tests

    [Fact]
    public void Read_WhenNoValue_ReturnsNone()
    {
        var status = BearerTokenReader.Read(StringValues.Empty, out var token);

        Assert.Equal(BearerTokenStatus.None, status);
        Assert.Equal(string.Empty, token);
    }

    [Theory]
    [InlineData("Basic dXNlcjpwYXNz")]
    [InlineData("DPoP a.b.c")]
    [InlineData("Bearerx a.b.c")]
    public void Read_WhenAnotherScheme_ReturnsNone(string header)
    {
        var status = BearerTokenReader.Read(header, out var token);

        Assert.Equal(BearerTokenStatus.None, status);
        Assert.Equal(string.Empty, token);
    }

    [Theory]
    [InlineData("Bearer a.b.c")]
    [InlineData("bEaReR a.b.c")]
    [InlineData("Bearer   a.b.c")]
    public void Read_WhenOneBearerToken_ReturnsTheToken(string header)
    {
        var status = BearerTokenReader.Read(header, out var token);

        Assert.Equal(BearerTokenStatus.Found, status);
        Assert.Equal("a.b.c", token);
    }

    [Fact]
    public void Read_WhenTheTokenUsesEveryB64TokenCharacter_ReturnsTheToken()
    {
        var status = BearerTokenReader.Read("Bearer aZ09-._~+/==", out var token);

        Assert.Equal(BearerTokenStatus.Found, status);
        Assert.Equal("aZ09-._~+/==", token);
    }

    [Fact]
    public void Read_WhenTwoValues_ReturnsMalformed()
    {
        var status = BearerTokenReader.Read(
            new StringValues(["Bearer a.b.c", "Bearer d.e.f"]),
            out var token
        );

        Assert.Equal(BearerTokenStatus.Malformed, status);
        Assert.Equal(string.Empty, token);
    }

    [Theory]
    [InlineData("Bearer")]
    [InlineData("Bearer ")]
    [InlineData("Bearer ==")]
    [InlineData("Bearer a,b")]
    [InlineData("Bearer a=b")]
    [InlineData("Bearer a b")]
    public void Read_WhenBearerHasNoValidToken_ReturnsMalformed(string header)
    {
        var status = BearerTokenReader.Read(header, out var token);

        Assert.Equal(BearerTokenStatus.Malformed, status);
        Assert.Equal(string.Empty, token);
    }

    [Theory]
    [InlineData("DPoP a.b.c")]
    [InlineData("dpop   a.b.c")]
    public void Read_WhenTheSchemeIsDPoPAndOneDPoPToken_ReturnsTheToken(string header)
    {
        var status = BearerTokenReader.Read(header, "DPoP", out var token);

        Assert.Equal(BearerTokenStatus.Found, status);
        Assert.Equal("a.b.c", token);
    }

    [Theory]
    [InlineData("Bearer a.b.c")]
    [InlineData("DPoPx a.b.c")]
    public void Read_WhenTheSchemeIsDPoPAndAnotherScheme_ReturnsNone(string header)
    {
        var status = BearerTokenReader.Read(header, "DPoP", out var token);

        Assert.Equal(BearerTokenStatus.None, status);
        Assert.Equal(string.Empty, token);
    }

    [Theory]
    [InlineData("DPoP")]
    [InlineData("DPoP a b")]
    public void Read_WhenTheSchemeIsDPoPAndNoValidToken_ReturnsMalformed(string header)
    {
        var status = BearerTokenReader.Read(header, "DPoP", out var token);

        Assert.Equal(BearerTokenStatus.Malformed, status);
        Assert.Equal(string.Empty, token);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Read_WhenTheValueIsBlank_ReturnsMalformed(string header)
    {
        var status = BearerTokenReader.Read(header, out var token);

        Assert.Equal(BearerTokenStatus.Malformed, status);
        Assert.Equal(string.Empty, token);
    }

    #endregion
}
