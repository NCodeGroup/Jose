// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using NCode.Buffers;

namespace NCode.Jwt.AspNetCore.Tests.Authentication;

public class JwtAuthenticationHandlerTests
{
    private const string WwwAuthenticate = "WWW-Authenticate";

    private static string CreateUnsignedToken()
    {
        static string Encode(string json) =>
            BinaryTextEncoding.EncodeToString(
                SecureEncoding.UTF8.GetBytes(json),
                BinaryTextFormat.Base64UrlStrict
            );

        var header = Encode("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        var payload = Encode(
            $"{{\"iss\":\"{BearerTestHost.Issuer}\",\"aud\":\"{BearerTestHost.Audience}\",\"sub\":\"attacker\",\"exp\":4102444800}}"
        );
        return $"{header}.{payload}.";
    }

    private static async ValueTask AssertInvalidTokenAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(
            ["Bearer error=\"invalid_token\""],
            response.Headers.GetValues(WwwAuthenticate)
        );
        Assert.Empty(await response.Content.ReadAsStringAsync(cancellationToken));
    }

    #region HandleAuthenticateAsync Tests

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenIsValid_ReachesTheEndpointWithItsClaims()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("alice", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenSaveTokenIsSet_KeepsTheToken()
    {
        await using var host = await BearerTestHost.StartAsync(
            options => options.SaveToken = true,
            CancellationToken.None
        );
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/token", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(token, await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenSaveTokenIsNotSet_KeepsNoToken()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/token", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("none", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenNoAuthorizationHeader_ReturnsNoResult()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await host.GetAsync("/result", null, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("none", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenAnotherScheme_ReturnsNoResult()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await host.GetWithAuthorizationAsync(
            "/result",
            ["Basic dXNlcjpwYXNz"],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("none", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    #endregion

    #region HandleChallengeAsync Tests

    [Fact]
    public async Task HandleChallengeAsync_WhenNoToken_AnswersBearerAlone()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await host.GetAsync("/orders", null, CancellationToken.None);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(["Bearer"], response.Headers.GetValues(WwwAuthenticate));
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheTokenExpired_AnswersInvalidToken()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(
            host.Key,
            "HS256",
            BearerTestHost.Issuer,
            TimeSpan.FromMinutes(-10),
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheSignatureIsWrong_AnswersInvalidToken()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(
            host.OtherKey,
            "HS256",
            BearerTestHost.Issuer,
            TimeSpan.FromMinutes(5),
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAlgorithmIsNotAllowed_AnswersInvalidToken()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(
            host.Key,
            "HS512",
            BearerTestHost.Issuer,
            TimeSpan.FromMinutes(5),
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheIssuerIsWrong_AnswersInvalidToken()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(
            host.Key,
            "HS256",
            "https://attacker.example",
            TimeSpan.FromMinutes(5),
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheTokenIsUnsigned_AnswersInvalidToken()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = CreateUnsignedToken();

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTwoAuthorizationValues_AnswersInvalidRequest()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetWithAuthorizationAsync(
            "/orders",
            [$"Bearer {token}", $"Bearer {token}"],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            ["Bearer error=\"invalid_request\""],
            response.Headers.GetValues(WwwAuthenticate)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenBearerHasNoToken_AnswersInvalidRequest()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await host.GetWithAuthorizationAsync(
            "/orders",
            ["Bearer"],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            ["Bearer error=\"invalid_request\""],
            response.Headers.GetValues(WwwAuthenticate)
        );
    }

    #endregion

    #region HandleForbiddenAsync Tests

    [Fact]
    public async Task HandleForbiddenAsync_WhenTheUserLacksTheRole_Answers403WithoutAChallenge()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/admin", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
    }

    #endregion
}
