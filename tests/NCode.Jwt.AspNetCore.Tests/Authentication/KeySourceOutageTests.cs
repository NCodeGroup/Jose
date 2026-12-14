// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;
using NCode.Buffers;
using NCode.Jose.Discovery;
using NCode.Jwt.AspNetCore.Authentication;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore.Tests.Authentication;

public class KeySourceOutageTests
{
    #region IsCause Tests

    [Fact]
    public void IsCause_WhenThereIsNoFailure_ReturnsFalse()
    {
        Assert.False(KeySourceOutage.IsCause(null));
    }

    [Fact]
    public void IsCause_WhenTheFailureIsADiscoveryException_ReturnsTrue()
    {
        var failure = new DiscoveryException("The key set can't be fetched.");

        Assert.True(KeySourceOutage.IsCause(failure));
    }

    [Fact]
    public void IsCause_WhenAnInnerExceptionIsADiscoveryException_ReturnsTrue()
    {
        var discovery = new DiscoveryException("The key set can't be fetched.");
        var validation = new JwtValidationException("The keys can't be resolved.", discovery);
        var failure = new InvalidOperationException("The token failed.", validation);

        Assert.True(KeySourceOutage.IsCause(failure));
    }

    [Fact]
    public void IsCause_WhenNoExceptionIsADiscoveryException_ReturnsFalse()
    {
        var inner = new InvalidOperationException("The signature is wrong.");
        var failure = new JwtValidationException("The token is refused.", inner);

        Assert.False(KeySourceOutage.IsCause(failure));
    }

    #endregion

    #region IsOutage Tests

    [Theory]
    [InlineData("replay_cache_unavailable")]
    [InlineData("nonce_service_unavailable")]
    [InlineData("status_list_unavailable")]
    public void IsOutage_WhenTheCodeIsAStoreOutage_ReturnsTrue(string failureCode)
    {
        Assert.True(KeySourceOutage.IsOutage(failureCode, null));
    }

    [Fact]
    public void IsOutage_WhenTheFailureIsADiscoveryException_ReturnsTrue()
    {
        var failure = new DiscoveryException("The key set can't be fetched.");

        Assert.True(KeySourceOutage.IsOutage("fetch_failed", failure));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("invalid_token")]
    [InlineData("dpop_proof_replayed")]
    [InlineData("Replay_Cache_Unavailable")]
    public void IsOutage_WhenNeitherTheCodeNorTheExceptionIsAnOutage_ReturnsFalse(
        string? failureCode
    )
    {
        var failure = new InvalidOperationException("The token failed.");

        Assert.False(KeySourceOutage.IsOutage(failureCode, failure));
    }

    #endregion

    #region IsAnswered Tests

    [Fact]
    public void IsAnswered_WhenTheStatusIs503_ReturnsTrue()
    {
        var context = new DefaultHttpContext();
        context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;

        Assert.True(KeySourceOutage.IsAnswered(context.Response));
    }

    [Theory]
    [InlineData(StatusCodes.Status200OK)]
    [InlineData(StatusCodes.Status401Unauthorized)]
    [InlineData(StatusCodes.Status502BadGateway)]
    [InlineData(StatusCodes.Status504GatewayTimeout)]
    public void IsAnswered_WhenTheStatusIsNot503_ReturnsFalse(int statusCode)
    {
        var context = new DefaultHttpContext();
        context.Response.StatusCode = statusCode;

        Assert.False(KeySourceOutage.IsAnswered(context.Response));
    }

    #endregion

    #region WriteProblemAsync Tests

    [Fact]
    public async Task WriteProblemAsync_WhenAnotherSchemeChallenged_RemovesItsChallenge()
    {
        var context = new DefaultHttpContext();
        await using var body = new MemoryStream();
        context.Response.Body = body;
        context.Response.Headers.Append(HeaderNames.WWWAuthenticate, "Bearer");

        await KeySourceOutage.WriteProblemAsync(
            context.Response,
            "replay_cache_unavailable",
            CancellationToken.None
        );

        Assert.False(context.Response.Headers.ContainsKey(HeaderNames.WWWAuthenticate));
    }

    [Fact]
    public async Task WriteProblemAsync_WhenCalled_WritesTheTitleStatusAndCode()
    {
        var context = new DefaultHttpContext();
        await using var body = new MemoryStream();
        context.Response.Body = body;

        await KeySourceOutage.WriteProblemAsync(
            context.Response,
            "fetch_failed",
            CancellationToken.None
        );

        Assert.Equal(
            """{"title":"Service Unavailable","status":503,"code":"fetch_failed"}""",
            SecureEncoding.UTF8.GetString(body.ToArray())
        );
    }

    [Fact]
    public async Task WriteProblemAsync_WhenCalled_SetsTheProblemDetailsMediaType()
    {
        var context = new DefaultHttpContext();
        await using var body = new MemoryStream();
        context.Response.Body = body;

        await KeySourceOutage.WriteProblemAsync(
            context.Response,
            "fetch_failed",
            CancellationToken.None
        );

        Assert.Equal("application/problem+json", context.Response.ContentType);
    }

    #endregion
}
