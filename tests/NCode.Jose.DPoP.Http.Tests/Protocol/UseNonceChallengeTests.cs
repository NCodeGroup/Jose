// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using NCode.Buffers;
using NCode.Jose.DPoP.Http.Protocol;

namespace NCode.Jose.DPoP.Http.Tests.Protocol;

/// <summary>
/// Provides unit tests for the <see cref="UseNonceChallenge"/> class.
/// </summary>
public class UseNonceChallengeTests
{
    /// <summary>
    /// The body of the error that asks for a new nonce.
    /// </summary>
    private const string UseNonceBody =
        "{\"error\":\"use_dpop_nonce\",\"error_description\":\"Authorization server requires nonce in DPoP proof\"}";

    /// <summary>
    /// Creates a response with a status and one <c>WWW-Authenticate</c> header for each challenge.
    /// </summary>
    private static HttpResponseMessage CreateChallenge(
        HttpStatusCode status,
        params string[] challenges
    )
    {
        var response = new HttpResponseMessage(status);
        foreach (var challenge in challenges)
        {
            response.Headers.TryAddWithoutValidation("WWW-Authenticate", challenge);
        }

        return response;
    }

    /// <summary>
    /// Creates a <c>400</c> response with a body, whose media type is <c>application/json</c> unless the body has one.
    /// </summary>
    private static HttpResponseMessage CreateError(HttpContent content)
    {
        content.Headers.ContentType ??= new MediaTypeHeaderValue("application/json");
        return new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = content };
    }

    /// <summary>
    /// Creates a JSON body from text.
    /// </summary>
    private static StringContent CreateJson(string text, string mediaType = "application/json") =>
        new(text, SecureEncoding.UTF8, mediaType);

    #region IsInChallenge Tests

    [Theory]
    [InlineData(
        "DPoP error=\"use_dpop_nonce\", error_description=\"Resource server requires nonce in DPoP proof\""
    )]
    [InlineData("dpop algs=\"ES256\", error=\"use_dpop_nonce\"")]
    [InlineData("Bearer realm=\"api\", DPoP error=\"use_dpop_nonce\"")]
    public void IsInChallenge_WhenADPoPChallengeAsksForTheNonce_ReturnsTrue(string challenge)
    {
        using var response = CreateChallenge(HttpStatusCode.Unauthorized, challenge);

        var result = UseNonceChallenge.IsInChallenge(response);

        Assert.True(result);
    }

    [Fact]
    public void IsInChallenge_WhenTheChallengesAreInTwoHeaders_ReturnsTrue()
    {
        using var response = CreateChallenge(
            HttpStatusCode.Unauthorized,
            "Bearer realm=\"api\"",
            "DPoP error=\"use_dpop_nonce\""
        );

        var result = UseNonceChallenge.IsInChallenge(response);

        Assert.True(result);
    }

    [Theory]
    [InlineData("DPoP error=\"invalid_dpop_proof\"")]
    [InlineData("Bearer error=\"use_dpop_nonce\"")]
    [InlineData("DPoP")]
    public void IsInChallenge_WhenNoDPoPChallengeAsksForTheNonce_ReturnsFalse(string challenge)
    {
        using var response = CreateChallenge(HttpStatusCode.Unauthorized, challenge);

        var result = UseNonceChallenge.IsInChallenge(response);

        Assert.False(result);
    }

    [Fact]
    public void IsInChallenge_WhenTheStatusIsNot401_ReturnsFalse()
    {
        using var response = CreateChallenge(
            HttpStatusCode.Forbidden,
            "DPoP error=\"use_dpop_nonce\""
        );

        var result = UseNonceChallenge.IsInChallenge(response);

        Assert.False(result);
    }

    #endregion

    #region IsInBodyAsync Tests

    [Fact]
    public async Task IsInBodyAsync_WhenTheErrorIsUseDPoPNonce_ReturnsTrueAndKeepsTheBody()
    {
        using var response = CreateError(CreateJson(UseNonceBody));

        var result = await UseNonceChallenge.IsInBodyAsync(response, CancellationToken.None);

        Assert.True(result);
        Assert.Equal(
            UseNonceBody,
            await response.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task IsInBodyAsync_WhenAnUnsizedBodyFits_ReturnsTrue()
    {
        using var content = new UnsizedContent(SecureEncoding.UTF8.GetBytes(UseNonceBody));
        using var response = CreateError(content);

        var result = await UseNonceChallenge.IsInBodyAsync(response, CancellationToken.None);

        Assert.True(result);
    }

    [Theory]
    [InlineData("{\"error\":\"invalid_dpop_proof\"}")]
    [InlineData("{\"error\":[\"use_dpop_nonce\"]}")]
    [InlineData("[\"use_dpop_nonce\"]")]
    [InlineData("{\"error\":\"use_dpop_nonce\"")]
    [InlineData("error=use_dpop_nonce")]
    public async Task IsInBodyAsync_WhenTheBodyIsNotTheError_ReturnsFalse(string body)
    {
        using var response = CreateError(CreateJson(body));

        var result = await UseNonceChallenge.IsInBodyAsync(response, CancellationToken.None);

        Assert.False(result);
    }

    // Each body escapes a UTF-16 surrogate that is not half of a pair, in the error, in a member's name or in another
    // string.
    [Theory]
    [InlineData("""{"error":"use_dpop_\ud800nonce"}""")]
    [InlineData("""{"\udc00":"use_dpop_nonce"}""")]
    [InlineData("""{"error":"use_dpop_nonce","error_description":"\ud83d"}""")]
    public async Task IsInBodyAsync_WhenTheBodyEscapesAnUnpairedSurrogate_ReturnsFalse(string body)
    {
        using var response = CreateError(CreateJson(body));

        var result = await UseNonceChallenge.IsInBodyAsync(response, CancellationToken.None);

        Assert.False(result);
    }

    // The body is {"error":"use_dpop_nonce","error_description":"?"} whose "?" is the byte 0xFF, which is not UTF-8.
    [Fact]
    public async Task IsInBodyAsync_WhenTheBodyIsNotUtf8_ReturnsFalse()
    {
        var bytes = SecureEncoding.UTF8.GetBytes(
            """{"error":"use_dpop_nonce","error_description":"?"}"""
        );
        bytes[^3] = 0xFF;
        using var response = CreateError(new ByteArrayContent(bytes));

        var result = await UseNonceChallenge.IsInBodyAsync(response, CancellationToken.None);

        Assert.False(result);
    }

    [Fact]
    public async Task IsInBodyAsync_WhenTheMediaTypeIsNotJson_ReturnsFalse()
    {
        using var response = CreateError(CreateJson(UseNonceBody, "text/plain"));

        var result = await UseNonceChallenge.IsInBodyAsync(response, CancellationToken.None);

        Assert.False(result);
    }

    [Fact]
    public async Task IsInBodyAsync_WhenTheStatusIsNot400_ReturnsFalse()
    {
        using var response = CreateError(CreateJson(UseNonceBody));
        response.StatusCode = HttpStatusCode.Unauthorized;

        var result = await UseNonceChallenge.IsInBodyAsync(response, CancellationToken.None);

        Assert.False(result);
    }

    [Fact]
    public async Task IsInBodyAsync_WhenTheLengthIsAtTheLimit_ReturnsTrue()
    {
        var bytes = SecureEncoding.UTF8.GetBytes(
            UseNonceBody.PadRight(UseNonceChallenge.MaxErrorBodySize)
        );
        Assert.Equal(UseNonceChallenge.MaxErrorBodySize, bytes.Length);
        using var response = CreateError(new ByteArrayContent(bytes));

        var result = await UseNonceChallenge.IsInBodyAsync(response, CancellationToken.None);

        Assert.True(result);
    }

    [Fact]
    public async Task IsInBodyAsync_WhenAnUnsizedBodyIsAtTheLimit_ReturnsTrue()
    {
        var bytes = SecureEncoding.UTF8.GetBytes(
            UseNonceBody.PadRight(UseNonceChallenge.MaxErrorBodySize)
        );
        Assert.Equal(UseNonceChallenge.MaxErrorBodySize, bytes.Length);
        using var content = new UnsizedContent(bytes);
        using var response = CreateError(content);

        var result = await UseNonceChallenge.IsInBodyAsync(response, CancellationToken.None);

        Assert.True(result);
    }

    [Fact]
    public async Task IsInBodyAsync_WhenTheLengthIsOverTheLimit_ReturnsFalseWithoutReadingIt()
    {
        var bytes = new byte[UseNonceChallenge.MaxErrorBodySize + 1];
        using var response = CreateError(new ByteArrayContent(bytes));

        var result = await UseNonceChallenge.IsInBodyAsync(response, CancellationToken.None);

        Assert.False(result);
        Assert.Equal(bytes, await response.Content.ReadAsByteArrayAsync(CancellationToken.None));
    }

    [Fact]
    public async Task IsInBodyAsync_WhenAnUnsizedBodyIsOverTheLimit_Throws()
    {
        using var content = new UnsizedContent(new byte[UseNonceChallenge.MaxErrorBodySize + 1]);
        using var response = CreateError(content);

        await Assert.ThrowsAsync<HttpRequestException>(async () =>
            await UseNonceChallenge.IsInBodyAsync(response, CancellationToken.None)
        );
    }

    #endregion

    #region IsUseNonceAsync Tests

    [Fact]
    public async Task IsUseNonceAsync_WhenAChallengeAsksForTheNonce_ReturnsTrue()
    {
        using var response = CreateChallenge(
            HttpStatusCode.Unauthorized,
            "DPoP error=\"use_dpop_nonce\""
        );

        var result = await UseNonceChallenge.IsUseNonceAsync(response, CancellationToken.None);

        Assert.True(result);
    }

    [Fact]
    public async Task IsUseNonceAsync_WhenAnErrorBodyAsksForTheNonce_ReturnsTrue()
    {
        using var content = CreateJson(UseNonceBody);
        using var response = CreateError(content);

        var result = await UseNonceChallenge.IsUseNonceAsync(response, CancellationToken.None);

        Assert.True(result);
    }

    [Fact]
    public async Task IsUseNonceAsync_WhenNeitherAsksForTheNonce_ReturnsFalse()
    {
        using var response = CreateChallenge(
            HttpStatusCode.Unauthorized,
            "DPoP error=\"invalid_token\""
        );

        var result = await UseNonceChallenge.IsUseNonceAsync(response, CancellationToken.None);

        Assert.False(result);
    }

    [Fact]
    public async Task IsUseNonceAsync_WhenTheResponseIsNull_Throws()
    {
        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await UseNonceChallenge.IsUseNonceAsync(null!, CancellationToken.None)
        );

        Assert.Equal("response", exception.ParamName);
    }

    #endregion
}
