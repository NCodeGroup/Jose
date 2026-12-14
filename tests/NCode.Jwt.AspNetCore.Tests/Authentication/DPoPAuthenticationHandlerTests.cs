// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.DPoP;
using NCode.Jose.Replay;
using NCode.Jwt.AspNetCore.Authentication;
using NCode.Jwt.AspNetCore.Logging;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;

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
    public async Task HandleAuthenticateAsync_WhenTheProofIsReplayed_AnswersInvalidDPoPProof()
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
    public async Task HandleAuthenticateAsync_WhenTheTokenExpired_AnswersInvalidToken()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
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
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenExpired_LogsItsFailureCode()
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
    public async Task HandleAuthenticateAsync_WhenANonceIsRequiredAndTheProofHasNone_AnswersUseDPoPNonce()
    {
        await using var host = await DPoPTestHost.StartAsync(
            options => options.RequireNonce = true,
            CancellationToken.None
        );

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/orders",
            CancellationToken.None
        );

        AssertChallenge(response, UseNonce);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenANonceIsRequiredAndTheProofHasNone_SendsANonceWithNoStore()
    {
        await using var host = await DPoPTestHost.StartAsync(
            options => options.RequireNonce = true,
            CancellationToken.None
        );

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/orders",
            CancellationToken.None
        );

        Assert.Single(response.Headers.GetValues("DPoP-Nonce"));
        Assert.Equal(["no-store"], response.Headers.GetValues("Cache-Control"));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheProofCarriesTheIssuedNonce_AcceptsIt()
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

        var nonce = Assert.Single(asked.Headers.GetValues("DPoP-Nonce"));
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
    public async Task HandleAuthenticateAsync_WhenBesideTheBearerScheme_LetsTheBearerSchemeAuthenticateABearerToken()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);
        var unbound = await host.IssueAsync(null, CancellationToken.None);

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/both",
            $"Bearer {unbound}",
            [],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("alice", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenBesideTheBearerScheme_AuthenticatesADPoPBoundToken()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/both",
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("alice", await response.Content.ReadAsStringAsync(CancellationToken.None));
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

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenIsNotBound_RaisesOnAuthenticationFailedWithTheBindingMismatch()
    {
        string? failureCode = null;
        var tokenIsValid = false;
        string? proofFailureCode = null;
        await using var host = await DPoPTestHost.StartAsync(
            options =>
                options.Events.OnAuthenticationFailed = (context, _) =>
                {
                    failureCode = context.FailureCode;
                    tokenIsValid = context.ValidationResult?.IsValid == true;
                    proofFailureCode = context.ProofValidationResult?.FailureCode;
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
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
        Assert.Equal(DPoPValidationFailureCodes.BindingMismatch, failureCode);
        Assert.True(tokenIsValid);
        Assert.Equal(DPoPValidationFailureCodes.BindingMismatch, proofFailureCode);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenOnTokenValidatedReplacesThePrincipal_AuthenticatesIt()
    {
        var proofIsValid = false;
        await using var host = await DPoPTestHost.StartAsync(
            options =>
                options.Events.OnTokenValidated = (context, _) =>
                {
                    proofIsValid = context.ProofValidationResult.IsValid;
                    context.Principal = new ClaimsPrincipal(
                        new ClaimsIdentity([new Claim("sub", "bob")], "test")
                    );
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/orders",
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(proofIsValid);
        Assert.Equal("bob", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenThePreviousNonceIsAccepted_AnswersWithTheCurrentNonce()
    {
        await using var host = await DPoPTestHost.StartAsync(
            options => options.RequireNonce = true,
            CancellationToken.None
        );
        var time = (FakeTimeProvider)host.App.Services.GetRequiredService<TimeProvider>();
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var firstToken = await host.IssueAsync(jkt, CancellationToken.None);
        var firstProof = await host.CreateProofAsync(
            host.ProofCredentials,
            HttpMethod.Get,
            "/orders",
            firstToken,
            null,
            CancellationToken.None
        );
        using var asked = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {firstToken}",
            [firstProof],
            CancellationToken.None
        );
        var previous = Assert.Single(asked.Headers.GetValues("DPoP-Nonce"));
        time.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        var token = await host.IssueAsync(jkt, CancellationToken.None);
        var proof = await host.CreateProofAsync(
            host.ProofCredentials,
            HttpMethod.Get,
            "/orders",
            token,
            previous,
            CancellationToken.None
        );

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            $"DPoP {token}",
            [proof],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var current = Assert.Single(response.Headers.GetValues("DPoP-Nonce"));
        Assert.NotEqual(previous, current);
        Assert.Equal(["no-store"], response.Headers.GetValues("Cache-Control"));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenSaveTokenIsSet_KeepsTheToken()
    {
        await using var host = await DPoPTestHost.StartAsync(
            options => options.SaveToken = true,
            CancellationToken.None
        );

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/token",
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync(CancellationToken.None);
        Assert.Equal(3, body.Split('.').Length);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenSaveTokenIsNotSet_KeepsNoToken()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/token",
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("none", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheRequestWasAbortedAndTheTokenIsRefused_ThrowsInsteadOfRefusingIt()
    {
        var failedRaised = false;
        var services = new ServiceCollection();
        services
            .AddOptions<DPoPAuthenticationOptions>(DPoPAuthenticationDefaults.AuthenticationScheme)
            .Configure(options =>
                options.Events.OnAuthenticationFailed = (_, _) =>
                {
                    failedRaised = true;
                    return ValueTask.CompletedTask;
                }
            );
        await using var provider = services.BuildServiceProvider();
        var handler = new DPoPAuthenticationHandler(
            provider.GetRequiredService<IOptionsMonitor<DPoPAuthenticationOptions>>(),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            new RefusingValidator(new OperationCanceledException()),
            new UnreachableRequestValidator()
        );
        var scheme = new AuthenticationScheme(
            DPoPAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(DPoPAuthenticationHandler)
        );
        using var aborted = new CancellationTokenSource();
        await aborted.CancelAsync();
        var httpContext = new DefaultHttpContext { RequestAborted = aborted.Token };
        httpContext.Request.Headers.Authorization = "DPoP a.b.c";
        httpContext.Request.Headers["DPoP"] = "d.e.f";
        await handler.InitializeAsync(scheme, httpContext);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => handler.AuthenticateAsync());

        Assert.False(failedRaised);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheRequestWasAbortedAndHasNoProof_ThrowsInsteadOfRefusingIt()
    {
        var failedRaised = false;
        var services = new ServiceCollection();
        services
            .AddOptions<DPoPAuthenticationOptions>(DPoPAuthenticationDefaults.AuthenticationScheme)
            .Configure(options =>
                options.Events.OnAuthenticationFailed = (_, _) =>
                {
                    failedRaised = true;
                    return ValueTask.CompletedTask;
                }
            );
        await using var provider = services.BuildServiceProvider();
        var handler = new DPoPAuthenticationHandler(
            provider.GetRequiredService<IOptionsMonitor<DPoPAuthenticationOptions>>(),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            new RefusingValidator(new InvalidOperationException("The token is refused.")),
            new UnreachableRequestValidator()
        );
        var scheme = new AuthenticationScheme(
            DPoPAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(DPoPAuthenticationHandler)
        );
        using var aborted = new CancellationTokenSource();
        await aborted.CancelAsync();
        var httpContext = new DefaultHttpContext { RequestAborted = aborted.Token };
        httpContext.Request.Headers.Authorization = "DPoP a.b.c";
        await handler.InitializeAsync(scheme, httpContext);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => handler.AuthenticateAsync());

        Assert.False(failedRaised);
    }

    #endregion

    #region HandleChallengeAsync Tests

    [Fact]
    public async Task HandleChallengeAsync_WhenNoCredentials_ListsTheProofAlgorithms()
    {
        await using var host = await DPoPTestHost.StartAsync(
            options => options.ProofAlgorithms = ["ES256", "PS256"],
            CancellationToken.None
        );

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            null,
            [],
            CancellationToken.None
        );

        AssertChallenge(response, "DPoP algs=\"ES256 PS256\"");
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenDPoPHasNoToken_AnswersInvalidRequest()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            "DPoP",
            [],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            ["DPoP error=\"invalid_request\", algs=\"ES256\""],
            response.Headers.GetValues(WwwAuthenticate)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAuthorizationValueIsBlank_AnswersInvalidRequest()
    {
        // HttpClient sends no header for an empty value, so BearerTokenReaderTests covers that one.
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            "   ",
            [],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            ["DPoP error=\"invalid_request\", algs=\"ES256\""],
            response.Headers.GetValues(WwwAuthenticate)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheReplayCacheCannotAnswer_Answers503WithItsCode()
    {
        await using var host = await DPoPTestHost.StartAsync(
            _ => { },
            services => services.AddSingleton<IReplayCache, ThrowingReplayCache>(),
            CancellationToken.None
        );

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/orders",
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
        Assert.Equal(
            """{"title":"Service Unavailable","status":503,"code":"replay_cache_unavailable"}""",
            await response.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheBearerSchemeChallengedFirst_Answers503WithoutItsChallenge()
    {
        await using var host = await DPoPTestHost.StartAsync(
            _ => { },
            services => services.AddSingleton<IReplayCache, ThrowingReplayCache>(),
            CancellationToken.None
        );

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/both",
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.False(
            response.Headers.Contains(WwwAuthenticate),
            "The 503 carries another scheme's challenge."
        );
        Assert.Equal(
            """{"title":"Service Unavailable","status":503,"code":"replay_cache_unavailable"}""",
            await response.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheBearerSchemeChallengesAfterIt_Answers503WithoutItsChallenge()
    {
        await using var host = await DPoPTestHost.StartAsync(
            _ => { },
            services => services.AddSingleton<IReplayCache, ThrowingReplayCache>(),
            CancellationToken.None
        );

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/dpop-first",
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
        Assert.Equal(
            """{"title":"Service Unavailable","status":503,"code":"replay_cache_unavailable"}""",
            await response.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenAnotherSchemeAnswered503_WritesNothing()
    {
        var challengeRaised = false;
        var services = new ServiceCollection();
        services
            .AddOptions<DPoPAuthenticationOptions>(DPoPAuthenticationDefaults.AuthenticationScheme)
            .Configure(options =>
                options.Events.OnChallenge = (_, _) =>
                {
                    challengeRaised = true;
                    return ValueTask.CompletedTask;
                }
            );
        await using var provider = services.BuildServiceProvider();
        var handler = new DPoPAuthenticationHandler(
            provider.GetRequiredService<IOptionsMonitor<DPoPAuthenticationOptions>>(),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            new RefusingValidator(new InvalidOperationException("The token is refused.")),
            new UnreachableRequestValidator()
        );
        var scheme = new AuthenticationScheme(
            DPoPAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(DPoPAuthenticationHandler)
        );
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers.Authorization = "DPoP a.b.c";
        httpContext.Request.Headers["DPoP"] = "d.e.f";
        httpContext.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        await handler.InitializeAsync(scheme, httpContext);

        await handler.ChallengeAsync(null);

        Assert.Equal(StatusCodes.Status503ServiceUnavailable, httpContext.Response.StatusCode);
        Assert.False(httpContext.Response.Headers.ContainsKey(WwwAuthenticate));
        Assert.False(challengeRaised);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheNonceServiceCannotAnswer_Answers503WithItsCode()
    {
        await using var host = await DPoPTestHost.StartAsync(
            options => options.RequireNonce = true,
            services => services.AddSingleton<IDPoPNonceService, ThrowingNonceService>(),
            CancellationToken.None
        );

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/orders",
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
        Assert.Equal(
            """{"title":"Service Unavailable","status":503,"code":"nonce_service_unavailable"}""",
            await response.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenANonceIsRequired_OnChallengeSeesTheNonce()
    {
        string? error = null;
        var statusCode = 0;
        string? nonce = null;
        await using var host = await DPoPTestHost.StartAsync(
            options =>
            {
                options.RequireNonce = true;
                options.Events.OnChallenge = (context, _) =>
                {
                    error = context.Error;
                    statusCode = context.StatusCode;
                    nonce = context.Nonce;
                    return ValueTask.CompletedTask;
                };
            },
            CancellationToken.None
        );

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/orders",
            CancellationToken.None
        );

        Assert.Equal("use_dpop_nonce", error);
        Assert.Equal(StatusCodes.Status401Unauthorized, statusCode);
        Assert.NotNull(nonce);
        Assert.Equal(nonce, Assert.Single(response.Headers.GetValues("DPoP-Nonce")));
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenOnChallengeHandlesTheResponse_WritesNothing()
    {
        await using var host = await DPoPTestHost.StartAsync(
            options =>
                options.Events.OnChallenge = (context, _) =>
                {
                    context.Response.StatusCode = StatusCodes.Status418ImATeapot;
                    context.HandleResponse();
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );

        using var response = await host.SendAsync(
            HttpMethod.Get,
            "/orders",
            null,
            [],
            CancellationToken.None
        );

        Assert.Equal(StatusCodes.Status418ImATeapot, (int)response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheReplayCacheCannotAnswerForTheToken_Answers503WithItsCode()
    {
        await using var host = await DPoPTestHost.StartAsync(
            options => options.ValidationParameters.ValidateTokenReplay(),
            services => services.AddSingleton<IReplayCache, ThrowingReplayCache>(),
            CancellationToken.None
        );
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(jkt, "token-1", CancellationToken.None);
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

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
        Assert.Equal(
            """{"title":"Service Unavailable","status":503,"code":"replay_cache_unavailable"}""",
            await response.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheStatusListCannotBeReadForTheToken_Answers503WithItsCode()
    {
        var listParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }.ValidateStatusListToken("https://issuer.example");
        await using var host = await DPoPTestHost.StartAsync(
            options =>
                options.ValidationParameters.ValidateTokenStatus(
                    new ThrowingStatusListTokenResolver(),
                    listParameters
                ),
            CancellationToken.None
        );
        var jkt = await host.GetThumbprintAsync(host.ProofCredentials, CancellationToken.None);
        var token = await host.IssueAsync(
            jkt,
            new Dictionary<string, object>
            {
                ["status"] = new Dictionary<string, object>
                {
                    ["status_list"] = new Dictionary<string, object>
                    {
                        ["idx"] = 0,
                        ["uri"] = "https://issuer.example/statuslists/1",
                    },
                },
            },
            CancellationToken.None
        );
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

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
        Assert.Equal(
            """{"title":"Service Unavailable","status":503,"code":"status_list_unavailable"}""",
            await response.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    #endregion

    #region HandleForbiddenAsync Tests

    [Fact]
    public async Task HandleForbiddenAsync_WhenTheUserLacksTheRole_Answers403WithoutAChallenge()
    {
        await using var host = await DPoPTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await SendBoundAsync(
            host,
            HttpMethod.Get,
            "/admin",
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
    }

    #endregion

    /// <summary>
    /// A request validator that no test reaches: every call returns a faulted task.
    /// </summary>
    private sealed class UnreachableRequestValidator : IDPoPRequestValidator
    {
        /// <inheritdoc />
        public ValueTask<DPoPRequestValidationResult> ValidateAsync(
            string proofJwt,
            DPoPRequestValidationParameters parameters,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromException<DPoPRequestValidationResult>(
                new InvalidOperationException("The request validator is never reached.")
            );
    }

    /// <summary>
    /// A nonce service that cannot answer: every call returns a faulted task, as an unreachable service does.
    /// </summary>
    private sealed class ThrowingNonceService : IDPoPNonceService
    {
        /// <inheritdoc />
        public ValueTask<string> IssueNonceAsync(CancellationToken cancellationToken) =>
            ValueTask.FromException<string>(
                new InvalidOperationException("The nonce service is unreachable.")
            );

        /// <inheritdoc />
        public ValueTask<DPoPNonceValidationResult> ValidateNonceAsync(
            string? nonce,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromException<DPoPNonceValidationResult>(
                new InvalidOperationException("The nonce service is unreachable.")
            );
    }
}
