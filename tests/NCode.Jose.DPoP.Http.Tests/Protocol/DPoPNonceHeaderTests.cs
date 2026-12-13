// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.DPoP.Http.Protocol;

namespace NCode.Jose.DPoP.Http.Tests.Protocol;

/// <summary>
/// Provides unit tests for the <see cref="DPoPNonceHeader"/> class.
/// </summary>
public class DPoPNonceHeaderTests
{
    /// <summary>
    /// Creates a response that carries one <c>DPoP-Nonce</c> header for each value.
    /// </summary>
    private static HttpResponseMessage CreateResponse(params string[] nonces)
    {
        var response = new HttpResponseMessage();
        foreach (var nonce in nonces)
        {
            response.Headers.TryAddWithoutValidation("DPoP-Nonce", nonce);
        }

        return response;
    }

    #region TryRead Tests

    [Fact]
    public void TryRead_WhenOneValidNonce_ReturnsIt()
    {
        using var response = CreateResponse("eyJ7S_zG.9FA-x~");

        var result = DPoPNonceHeader.TryRead(response, out var nonce);

        Assert.True(result);
        Assert.Equal("eyJ7S_zG.9FA-x~", nonce);
    }

    [Fact]
    public void TryRead_WhenNoHeader_ReturnsFalse()
    {
        using var response = CreateResponse();

        var result = DPoPNonceHeader.TryRead(response, out var nonce);

        Assert.False(result);
        Assert.Null(nonce);
    }

    [Fact]
    public void TryRead_WhenTwoHeaders_ReturnsFalse()
    {
        using var response = CreateResponse("first", "second");

        var result = DPoPNonceHeader.TryRead(response, out var nonce);

        Assert.False(result);
        Assert.Null(nonce);
    }

    [Theory]
    [InlineData("")]
    [InlineData("two words")]
    [InlineData("quote\"d")]
    [InlineData("back\\slash")]
    [InlineData("caf\u00e9")]
    public void TryRead_WhenTheValueIsNotANonce_ReturnsFalse(string value)
    {
        using var response = CreateResponse(value);

        var result = DPoPNonceHeader.TryRead(response, out var nonce);

        Assert.False(result);
        Assert.Null(nonce);
    }

    #endregion

    #region IsNonce Tests

    [Fact]
    public void IsNonce_WhenEachAsciiCharacter_AcceptsOnlyNqchar()
    {
        for (var code = 0; code <= 0x7F; code++)
        {
            var c = (char)code;
            var expected = c is '\x21' or (>= '\x23' and <= '\x5B') or (>= '\x5D' and <= '\x7E');

            Assert.Equal(expected, DPoPNonceHeader.IsNonce([c]));
        }
    }

    [Fact]
    public void IsNonce_WhenEmpty_ReturnsFalse()
    {
        Assert.False(DPoPNonceHeader.IsNonce([]));
    }

    #endregion
}
