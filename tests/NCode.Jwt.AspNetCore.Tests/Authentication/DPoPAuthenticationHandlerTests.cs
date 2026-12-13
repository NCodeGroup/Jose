// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using NCode.Jwt.AspNetCore.Logging;

namespace NCode.Jwt.AspNetCore.Tests.Authentication;

public class DPoPAuthenticationHandlerTests
{
    private const string WwwAuthenticate = "WWW-Authenticate";

    private const string InvalidToken = "DPoP error=\"invalid_token\", algs=\"ES256\"";

    private const string InvalidProof = "DPoP error=\"invalid_dpop_proof\", algs=\"ES256\"";

    private const string UseNonce = "DPoP error=\"use_dpop_nonce\", algs=\"ES256\"";

    private static async ValueTask<HttpResponseMessage> SendBoundAsync(
        DPoPTestHost host,
        HttpMethod method,
        string path,
        CancellationToken cancellationToken
    )
    {
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, cancellationToken);
        var token = await host.IssueAsync(jkt, cancellationToken);
        var proof = await host.CreateProofAsync(
            host.ProofCredentials,
            method,
            path,
            token,
            null,
            cancellationToken
        );
        return await host.SendAsync(method, path, $"DPoP {token}", [proof], cancellationToken);
    }

    private static void AssertChallenge(HttpResponseMessage response, string expected)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal([expected], response.Headers.GetValues(WwwAuthenticate));
    }

    #region HandleAuthenticateAsync Tests

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenAndItsProofAreValid_ReachesTheEndpointWithItsClaims()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/orders",
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("alice", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheProofIsSignedByAnotherKey_AnswersInvalidToken()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, CancellationToken.None);
        var proof = await host.CreateProofAsync(
            host.OtherProofCredentials,
            HttpMethod.Get,
            "/orders",
            token,
            null,
            CancellationToken.None
        );

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [proof],
            CancellationToken.None
        );

        AssertChallenge(response, InvalidToken);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheProofIsSentTwice_AcceptsItThenAnswersInvalidDPoPProof()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, CancellationToken.None);
        var proof = await host.CreateProofAsync(
            host.ProofCredentials,
            HttpMethod.Get,
            "/orders",
            token,
            null,
            CancellationToken.None
        );

        using var first = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [proof],
            CancellationToken.None
        );
        using var second = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [proof],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        AssertChallenge(second, InvalidProof);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenIsNotBound_AnswersInvalidToken()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(null, CancellationToken.None);
        var proof = await host.CreateProofAsync(
            host.ProofCredentials,
            HttpMethod.Get,
            "/orders",
            token,
            null,
            CancellationToken.None
        );

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [proof],
            CancellationToken.None
        );

        AssertChallenge(response, InvalidToken);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheProofHasNoAth_AnswersInvalidDPoPProof()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, CancellationToken.None);
        var proof = await host.CreateProofAsync(
            host.ProofCredentials,
            HttpMethod.Get,
            "/orders",
            null,
            null,
            CancellationToken.None
        );

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [proof],
            CancellationToken.None
        );

        AssertChallenge(response, InvalidProof);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheProofIsForAnotherMethod_AnswersInvalidDPoPProof()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, CancellationToken.None);
        var proof = await host.CreateProofAsync(
            host.ProofCredentials,
            HttpMethod.Post,
            "/orders",
            token,
            null,
            CancellationToken.None
        );

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [proof],
            CancellationToken.None
        );

        AssertChallenge(response, InvalidProof);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenNoProof_AnswersInvalidDPoPProof()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, CancellationToken.None);

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [],
            CancellationToken.None
        );

        AssertChallenge(response, InvalidProof);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTwoProofs_AnswersInvalidDPoPProof()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, CancellationToken.None);
        var proof = await host.CreateProofAsync(
            host.ProofCredentials,
            HttpMethod.Get,
            "/orders",
            token,
            null,
            CancellationToken.None
        );

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [proof, proof],
            CancellationToken.None
        );

        AssertChallenge(response, InvalidProof);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenExpired_AnswersInvalidTokenAndLogsIt()
    {
        var logs = new FakeLoggerProvider();
        await using var host = await DPoPTestHost.StartAsync(
            _ => { },
            services => services.AddSingleton<ILoggerProvider>(logs),
            CancellationToken.None
        );
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, TimeSpan.FromMinutes(-10), CancellationToken.None);
        var proof = await host.CreateProofAsync(
            host.ProofCredentials,
            HttpMethod.Get,
            "/orders",
            token,
            null,
            CancellationToken.None
        );

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [proof],
            CancellationToken.None
        );

        AssertChallenge(response, InvalidToken);
        var records = logs.Collector.GetSnapshot();
        var entry = Assert.Single(records, candidate =>
            candidate.Id.Id == EventIds.DPoPTokenRefused
        );
        Assert.Equal(2004, entry.Id.Id);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal("The DPoP scheme refused a DPoP-bound access token: expired.", entry.Message);
        Assert.NotNull(entry.Exception);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheProofIsSignedByAnotherKey_LogsItsFailureCode()
    {
        var logs = new FakeLoggerProvider();
        await using var host = await DPoPTestHost.StartAsync(
            _ => { },
            services => services.AddSingleton<ILoggerProvider>(logs),
            CancellationToken.None
        );
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, CancellationToken.None);
        var proof = await host.CreateProofAsync(
            host.OtherProofCredentials,
            HttpMethod.Get,
            "/orders",
            token,
            null,
            CancellationToken.None
        );

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [proof],
            CancellationToken.None
        );

        var records = logs.Collector.GetSnapshot();
        var entry = Assert.Single(records, candidate =>
            candidate.Id.Id == EventIds.DPoPProofRefused
        );
        Assert.Equal(2005, entry.Id.Id);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal("The DPoP scheme refused a DPoP proof: dpop_binding_mismatch.", entry.Message);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheProofIsRefused_LogsNoPartOfTheProofOrTheToken()
    {
        var logs = new FakeLoggerProvider();
        await using var host = await DPoPTestHost.StartAsync(
            _ => { },
            services => services.AddSingleton<ILoggerProvider>(logs),
            CancellationToken.None
        );
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, CancellationToken.None);
        var proof = await host.CreateProofAsync(
            host.OtherProofCredentials,
            HttpMethod.Get,
            "/orders",
            token,
            null,
            CancellationToken.None
        );

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [proof],
            CancellationToken.None
        );

        var records = logs.Collector.GetSnapshot();
        Assert.Contains(records, candidate => candidate.Id.Id == EventIds.DPoPProofRefused);
        Assert.DoesNotContain(records, candidate =>
            candidate.Message.Contains(proof)
            || candidate.Message.Contains(token)
            || candidate.Exception?.ToString().Contains(proof) == true
            || candidate.Exception?.ToString().Contains(token) == true
        );
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenNoAuthorizationHeader_ReturnsNoResult()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/result",
            null,
            [],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("none", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenABearerToken_ReturnsNoResult()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(null, CancellationToken.None);

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/result",
            $"Bearer {token}",
            [],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("none", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenANonceIsRequired_AsksForItThenAcceptsIt()
    {
        await using var host = await DPoPTestHost.StartAsync(
            options => options.RequireNonce = true,
            CancellationToken.None
        );
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, CancellationToken.None);
        var first = await host.CreateProofAsync(
            host.ProofCredentials,
            HttpMethod.Get,
            "/orders",
            token,
            null,
            CancellationToken.None
        );

        using var asked = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [first],
            CancellationToken.None
        );

        AssertChallenge(asked, UseNonce);
        var nonce = Assert.Single(asked.Headers.GetValues("DPoP-Nonce"));
        Assert.Equal(["no-store"], asked.Headers.GetValues("Cache-Control"));
        var second = await host.CreateProofAsync(
            host.ProofCredentials,
            HttpMethod.Get,
            "/orders",
            token,
            nonce,
            CancellationToken.None
        );

        using var accepted = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [second],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenBesideTheBearerScheme_EachAuthenticatesItsOwnToken()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
        var unbound = await host.IssueAsync(null, CancellationToken.None);

        using var bearer = await host.SendAsync(
            HttpMethod.Get,
            "/both",
            $"Bearer {unbound}",
            [],
            CancellationToken.None
        );
        using var dpop = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/both",
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, bearer.StatusCode);
        Assert.Equal("alice", await bearer.Content.ReadAsStringAsync(CancellationToken.None));
        Assert.Equal(HttpStatusCode.OK, dpop.StatusCode);
        Assert.Equal("alice", await dpop.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenBesideTheBearerScheme_ABoundTokenSentAsBearerIsRefused()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, CancellationToken.None);

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/both",
            $"Bearer {token}",
            [],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(
            "Bearer error=\"invalid_token\"",
            response.Headers.GetValues(WwwAuthenticate)
        );
    }

    #endregion
}
