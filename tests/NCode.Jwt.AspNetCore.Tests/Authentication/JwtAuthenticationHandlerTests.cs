// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Jose.Discovery;
using NCode.Jose.Replay;
using NCode.Jwt.AspNetCore.Authentication;
using NCode.Jwt.AspNetCore.Logging;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;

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

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheRequestWasAborted_ThrowsInsteadOfRefusingTheToken()
    {
        var failedRaised = false;
        var services = new ServiceCollection();
        services
            .AddOptions<JwtAuthenticationOptions>(JwtAuthenticationDefaults.AuthenticationScheme)
            .Configure(options =>
                options.Events.OnAuthenticationFailed = (_, _) =>
                {
                    failedRaised = true;
                    return ValueTask.CompletedTask;
                }
            );
        await using var provider = services.BuildServiceProvider();
        var handler = new JwtAuthenticationHandler(
            provider.GetRequiredService<IOptionsMonitor<JwtAuthenticationOptions>>(),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            new RefusingValidator(new OperationCanceledException())
        );
        var scheme = new AuthenticationScheme(
            JwtAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(JwtAuthenticationHandler)
        );
        using var aborted = new CancellationTokenSource();
        await aborted.CancelAsync();
        var httpContext = new DefaultHttpContext { RequestAborted = aborted.Token };
        httpContext.Request.Headers.Authorization = "Bearer a.b.c";
        await handler.InitializeAsync(scheme, httpContext);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => handler.AuthenticateAsync());

        Assert.False(failedRaised);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenIsRefused_LogsItsFailureCode()
    {
        var logs = new FakeLoggerProvider();
        await using var host = await BearerTestHost.StartAsync(
            _ => { },
            logs,
            CancellationToken.None
        );
        var token = await host.IssueAsync(
            host.Key,
            "HS256",
            BearerTestHost.Issuer,
            TimeSpan.FromMinutes(-10),
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        var records = logs.Collector.GetSnapshot();
        var entry = Assert.Single(records, candidate =>
            candidate.Id.Id == EventIds.BearerTokenRefused
        );
        Assert.Equal(2001, entry.Id.Id);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal(
            $"The Bearer scheme refused a bearer token: {JwtValidationFailureCodes.Expired}.",
            entry.Message
        );
        Assert.NotNull(entry.Exception);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenIsRefused_LogsNoPartOfTheToken()
    {
        var logs = new FakeLoggerProvider();
        await using var host = await BearerTestHost.StartAsync(
            _ => { },
            logs,
            CancellationToken.None
        );
        var token = await host.IssueAsync(
            host.Key,
            "HS256",
            BearerTestHost.Issuer,
            TimeSpan.FromMinutes(-10),
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        var records = logs.Collector.GetSnapshot();
        Assert.Contains(records, candidate => candidate.Id.Id == EventIds.BearerTokenRefused);
        Assert.DoesNotContain(records, candidate =>
            candidate.Message.Contains(token)
            || candidate.Exception?.ToString().Contains(token) == true
        );
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheHeaderIsMalformed_LogsItsMalformedHeader()
    {
        var logs = new FakeLoggerProvider();
        await using var host = await BearerTestHost.StartAsync(
            _ => { },
            logs,
            CancellationToken.None
        );

        using var response = await host.GetWithAuthorizationAsync(
            "/orders",
            ["Bearer a,b"],
            CancellationToken.None
        );

        var records = logs.Collector.GetSnapshot();
        var entry = Assert.Single(records, candidate =>
            candidate.Id.Id == EventIds.AuthorizationHeaderMalformed
        );
        Assert.Equal(2002, entry.Id.Id);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal("The Bearer scheme refused a malformed Authorization header.", entry.Message);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheHeaderIsMalformed_LogsNoPartOfTheHeader()
    {
        const string token = "a,b";
        var logs = new FakeLoggerProvider();
        await using var host = await BearerTestHost.StartAsync(
            _ => { },
            logs,
            CancellationToken.None
        );

        using var response = await host.GetWithAuthorizationAsync(
            "/orders",
            [$"Bearer {token}"],
            CancellationToken.None
        );

        var records = logs.Collector.GetSnapshot();
        Assert.Contains(records, candidate =>
            candidate.Id.Id == EventIds.AuthorizationHeaderMalformed
        );
        Assert.DoesNotContain(records, candidate => candidate.Message.Contains(token));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenIsDPoPBound_AnswersInvalidTokenAndLogsIt()
    {
        var logs = new FakeLoggerProvider();
        await using var host = await BearerTestHost.StartAsync(
            _ => { },
            logs,
            CancellationToken.None
        );
        var token = await host.IssueAsync(
            new Dictionary<string, object> { ["cnf"] = JsonElement.Parse("""{"jkt":"abc"}""") },
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
        var records = logs.Collector.GetSnapshot();
        var entry = Assert.Single(records, candidate =>
            candidate.Id.Id == EventIds.BoundTokenPresentedAsBearer
        );
        Assert.Equal(2003, entry.Id.Id);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal(
            "The Bearer scheme refused a DPoP-bound token presented as a bearer token.",
            entry.Message
        );
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheCnfNamesNoJkt_ReachesTheEndpoint()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(
            new Dictionary<string, object> { ["cnf"] = JsonElement.Parse("""{"jkt":42}""") },
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenIsInTheQueryString_IgnoresIt()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync(
            $"/orders?access_token={token}",
            null,
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(["Bearer"], response.Headers.GetValues(WwwAuthenticate));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenIsInTheFormBody_IgnoresIt()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(CancellationToken.None);
        using var client = host.App.GetTestClient();
        using var content = new FormUrlEncodedContent([
            new KeyValuePair<string?, string?>("access_token", token),
        ]);

        using var response = await client.PostAsync("/orders", content, CancellationToken.None);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(["Bearer"], response.Headers.GetValues(WwwAuthenticate));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenOnMessageReceivedSuppliesAToken_AuthenticatesWithIt()
    {
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnMessageReceived = (context, _) =>
                {
                    context.Token = context.Request.Query["access_token"];
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync(
            $"/orders?access_token={token}",
            null,
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("alice", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenOnMessageReceivedEndsWithNoResult_IgnoresTheHeader()
    {
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnMessageReceived = (context, _) =>
                {
                    context.NoResult();
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/result", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("none", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenOnMessageReceivedFails_AnswersInvalidToken()
    {
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnMessageReceived = (context, _) =>
                {
                    context.Fail(new InvalidOperationException("The host refused the request."));
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenOnTokenValidatedFails_AnswersInvalidToken()
    {
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnTokenValidated = (context, _) =>
                {
                    context.Fail("The host refused the token.");
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenOnTokenValidatedReplacesThePrincipal_AuthenticatesIt()
    {
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnTokenValidated = (context, _) =>
                {
                    context.Principal = new ClaimsPrincipal(
                        new ClaimsIdentity([new Claim("sub", "bob")], "test")
                    );
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("bob", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenOnTokenValidatedClearsThePrincipal_ReturnsNoResult()
    {
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnTokenValidated = (context, _) =>
                {
                    context.Principal = null;
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/result", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("none", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheTokenExpired_RaisesOnAuthenticationFailedWithItsCode()
    {
        string? failureCode = null;
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnAuthenticationFailed = (context, _) =>
                {
                    failureCode = context.ValidationResult.FailureCode;
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var token = await host.IssueAsync(
            host.Key,
            "HS256",
            BearerTestHost.Issuer,
            TimeSpan.FromMinutes(-10),
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.Expired, failureCode);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenEventsIsADerivedType_RaisesItsTokenValidatedOverride()
    {
        var events = new RecordingEvents();
        await using var host = await BearerTestHost.StartAsync(
            options => options.Events = events,
            CancellationToken.None
        );
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(["TokenValidated"], events.Raised);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenEventsIsADerivedType_RaisesItsAuthenticationFailedOverride()
    {
        var events = new RecordingEvents();
        await using var host = await BearerTestHost.StartAsync(
            options => options.Events = events,
            CancellationToken.None
        );
        var token = await host.IssueAsync(
            host.OtherKey,
            "HS256",
            BearerTestHost.Issuer,
            TimeSpan.FromMinutes(5),
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(["AuthenticationFailed"], events.Raised);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenEventsTypeNamesAService_RaisesThatServicesEvents()
    {
        var events = new RecordingEvents();
        var services = new ServiceCollection();
        services.AddSingleton(events);
        services
            .AddOptions<JwtAuthenticationOptions>(JwtAuthenticationDefaults.AuthenticationScheme)
            .Configure(options => options.EventsType = typeof(RecordingEvents));
        await using var provider = services.BuildServiceProvider();
        var handler = new JwtAuthenticationHandler(
            provider.GetRequiredService<IOptionsMonitor<JwtAuthenticationOptions>>(),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            new RefusingValidator(new InvalidOperationException("The token is refused."))
        );
        var scheme = new AuthenticationScheme(
            JwtAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(JwtAuthenticationHandler)
        );
        var httpContext = new DefaultHttpContext { RequestServices = provider };
        httpContext.Request.Headers.Authorization = "Bearer a.b.c";
        await handler.InitializeAsync(scheme, httpContext);

        await handler.AuthenticateAsync();

        Assert.Equal(["AuthenticationFailed"], events.Raised);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheAuthoritysKeySignedTheToken_ReachesTheEndpoint()
    {
        await using var host = await AuthorityTestHost.StartAsync(_ => { }, CancellationToken.None);
        var key = host.CreateKey("key-1");
        host.Publish(key);
        var token = await host.IssueAsync(key, CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("alice", await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_WhenTheAuthorityRotatedItsKey_AcceptsTheNewKeyOnItsFirstUse()
    {
        await using var host = await AuthorityTestHost.StartAsync(_ => { }, CancellationToken.None);
        var oldKey = host.CreateKey("key-1");
        var newKey = host.CreateKey("key-2");
        host.Publish(oldKey);
        var oldToken = await host.IssueAsync(oldKey, CancellationToken.None);
        using var before = await host.GetAsync("/orders", oldToken, CancellationToken.None);
        Assert.Equal(HttpStatusCode.OK, before.StatusCode);
        host.Publish(oldKey, newKey);
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var newToken = await host.IssueAsync(newKey, CancellationToken.None);

        using var response = await host.GetAsync("/orders", newToken, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    #endregion

    #region HandleChallengeAsync Tests

    [Fact]
    public async Task HandleChallengeAsync_WhenAnotherSchemeChallengedFirst_KeepsItsChallenge()
    {
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await host.GetAsync("/challenges", null, CancellationToken.None);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(
            ["Basic realm=\"legacy\"", "Bearer"],
            response.Headers.GetValues(WwwAuthenticate)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenAnotherSchemeAnswered503_WritesNothing()
    {
        var challengeRaised = false;
        var services = new ServiceCollection();
        services
            .AddOptions<JwtAuthenticationOptions>(JwtAuthenticationDefaults.AuthenticationScheme)
            .Configure(options =>
                options.Events.OnChallenge = (_, _) =>
                {
                    challengeRaised = true;
                    return ValueTask.CompletedTask;
                }
            );
        await using var provider = services.BuildServiceProvider();
        var handler = new JwtAuthenticationHandler(
            provider.GetRequiredService<IOptionsMonitor<JwtAuthenticationOptions>>(),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            new RefusingValidator(new InvalidOperationException("The token is refused."))
        );
        var scheme = new AuthenticationScheme(
            JwtAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(JwtAuthenticationHandler)
        );
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers.Authorization = "Bearer a.b.c";
        httpContext.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        await handler.InitializeAsync(scheme, httpContext);

        await handler.ChallengeAsync(null);

        Assert.Equal(StatusCodes.Status503ServiceUnavailable, httpContext.Response.StatusCode);
        Assert.False(httpContext.Response.Headers.ContainsKey(WwwAuthenticate));
        Assert.False(challengeRaised);
    }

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
        var events = new RecordingEvents();
        await using var host = await BearerTestHost.StartAsync(
            options => options.Events = events,
            CancellationToken.None
        );
        var token = await host.IssueAsync(
            host.OtherKey,
            "HS256",
            BearerTestHost.Issuer,
            TimeSpan.FromMinutes(5),
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
        Assert.Equal(JwtValidationFailureCodes.InvalidSignature, events.FailureCode);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAlgorithmIsNotAllowed_AnswersInvalidToken()
    {
        var events = new RecordingEvents();
        await using var host = await BearerTestHost.StartAsync(
            options => options.Events = events,
            CancellationToken.None
        );
        var token = await host.IssueAsync(
            host.Key,
            "HS512",
            BearerTestHost.Issuer,
            TimeSpan.FromMinutes(5),
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, events.FailureCode);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheIssuerIsWrong_AnswersInvalidToken()
    {
        var events = new RecordingEvents();
        await using var host = await BearerTestHost.StartAsync(
            options => options.Events = events,
            CancellationToken.None
        );
        var token = await host.IssueAsync(
            host.Key,
            "HS256",
            "https://attacker.example",
            TimeSpan.FromMinutes(5),
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, events.FailureCode);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheTokenIsUnsigned_AnswersInvalidToken()
    {
        var events = new RecordingEvents();
        await using var host = await BearerTestHost.StartAsync(
            options => options.Events = events,
            CancellationToken.None
        );
        var token = CreateUnsignedToken();

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, events.FailureCode);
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

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAuthorizationValueIsBlank_AnswersInvalidRequest()
    {
        // HttpClient sends no header for an empty value, so BearerTokenReaderTests covers that one.
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);

        using var response = await host.GetWithAuthorizationAsync(
            "/orders",
            ["   "],
            CancellationToken.None
        );

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            ["Bearer error=\"invalid_request\""],
            response.Headers.GetValues(WwwAuthenticate)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenOnChallengeHandlesTheResponse_WritesNothing()
    {
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnChallenge = (context, _) =>
                {
                    context.Response.StatusCode = StatusCodes.Status418ImATeapot;
                    context.HandleResponse();
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", null, CancellationToken.None);

        Assert.Equal(StatusCodes.Status418ImATeapot, (int)response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheTokenIsRefused_OnChallengeSeesTheRefusal()
    {
        string? error = null;
        var statusCode = 0;
        Exception? failure = null;
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnChallenge = (context, _) =>
                {
                    error = context.Error;
                    statusCode = context.StatusCode;
                    failure = context.AuthenticateFailure;
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", "a.b.c", CancellationToken.None);

        Assert.Equal("invalid_token", error);
        Assert.Equal(StatusCodes.Status401Unauthorized, statusCode);
        Assert.NotNull(failure);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheHeaderIsMalformed_OnChallengeSeesTheMalformedHeader()
    {
        string? error = null;
        var statusCode = 0;
        Exception? failure = null;
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnChallenge = (context, _) =>
                {
                    error = context.Error;
                    statusCode = context.StatusCode;
                    failure = context.AuthenticateFailure;
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );

        using var response = await host.GetWithAuthorizationAsync(
            "/orders",
            ["Bearer a,b"],
            CancellationToken.None
        );

        Assert.Equal("invalid_request", error);
        Assert.Equal(StatusCodes.Status400BadRequest, statusCode);
        Assert.NotNull(failure);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenNoToken_OnChallengeSeesNoFailure()
    {
        string? error = null;
        var statusCode = 0;
        Exception? failure = null;
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnChallenge = (context, _) =>
                {
                    error = context.Error;
                    statusCode = context.StatusCode;
                    failure = context.AuthenticateFailure;
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", null, CancellationToken.None);

        Assert.Null(error);
        Assert.Equal(StatusCodes.Status401Unauthorized, statusCode);
        Assert.Null(failure);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenOnChallengeChangesTheAnswer_WritesTheChangedAnswer()
    {
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnChallenge = (context, _) =>
                {
                    context.Error = "insufficient_scope";
                    context.StatusCode = StatusCodes.Status403Forbidden;
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", null, CancellationToken.None);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(
            ["Bearer error=\"insufficient_scope\""],
            response.Headers.GetValues(WwwAuthenticate)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheTokenNamesAnotherIssuerThanTheAuthority_AnswersInvalidToken()
    {
        await using var host = await AuthorityTestHost.StartAsync(_ => { }, CancellationToken.None);
        var key = host.CreateKey("key-1");
        host.Publish(key);
        var token = await host.IssueAsync(
            key,
            "https://other.example",
            AuthorityTestHost.Audience,
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAuthoritysTokenHasAnotherAudience_AnswersInvalidToken()
    {
        await using var host = await AuthorityTestHost.StartAsync(_ => { }, CancellationToken.None);
        var key = host.CreateKey("key-1");
        host.Publish(key);
        var token = await host.IssueAsync(
            key,
            AuthorityTestHost.Authority,
            "https://other-api.example",
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenAKeyOutsideTheAuthoritysSetSignedTheToken_AnswersInvalidToken()
    {
        await using var host = await AuthorityTestHost.StartAsync(_ => { }, CancellationToken.None);
        var published = host.CreateKey("key-1");
        var outside = host.CreateKey("key-1");
        host.Publish(published);
        var token = await host.IssueAsync(outside, CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        await AssertInvalidTokenAsync(response, CancellationToken.None);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAuthorityIsUnreachable_Answers503WithAProblemDetailsBody()
    {
        await using var host = await AuthorityTestHost.StartAsync(_ => { }, CancellationToken.None);
        var key = host.CreateKey("key-1");
        host.MakeUnreachable();
        var token = await host.IssueAsync(key, CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(
            """{"title":"Service Unavailable","status":503,"code":"fetch_failed"}""",
            await response.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAuthorityIsUnreachable_SendsNoChallenge()
    {
        await using var host = await AuthorityTestHost.StartAsync(_ => { }, CancellationToken.None);
        var key = host.CreateKey("key-1");
        host.MakeUnreachable();
        var token = await host.IssueAsync(key, CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAuthoritysMetadataNamesAnotherIssuer_Answers503WithIssuerMismatch()
    {
        await using var host = await AuthorityTestHost.StartAsync(_ => { }, CancellationToken.None);
        var key = host.CreateKey("key-1");
        host.Publish(key);
        host.ServeIssuer("https://issuer.example/");
        var token = await host.IssueAsync(key, CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(
            """{"title":"Service Unavailable","status":503,"code":"issuer_mismatch"}""",
            await response.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAuthorityIsUnreachable_OnChallengeSeesTheOutage()
    {
        string? error = "unset";
        var statusCode = 0;
        Exception? failure = null;
        await using var host = await AuthorityTestHost.StartAsync(
            options =>
                options.Events.OnChallenge = (context, _) =>
                {
                    error = context.Error;
                    statusCode = context.StatusCode;
                    failure = context.AuthenticateFailure;
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var key = host.CreateKey("key-1");
        host.MakeUnreachable();
        var token = await host.IssueAsync(key, CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Null(error);
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, statusCode);
        Assert.IsType<DiscoveryException>(failure?.InnerException);
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAuthorityIsUnreachableAndOnChallengeSetsAnotherStatus_WritesTheOrdinaryChallenge()
    {
        await using var host = await AuthorityTestHost.StartAsync(
            options =>
                options.Events.OnChallenge = (context, _) =>
                {
                    context.Error = "insufficient_scope";
                    context.StatusCode = StatusCodes.Status403Forbidden;
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var key = host.CreateKey("key-1");
        host.MakeUnreachable();
        var token = await host.IssueAsync(key, CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(
            ["Bearer error=\"insufficient_scope\""],
            response.Headers.GetValues(WwwAuthenticate)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAuthorityIsUnreachableAndOnChallengeSetsAnotherStatus_WritesNoProblemBody()
    {
        await using var host = await AuthorityTestHost.StartAsync(
            options =>
                options.Events.OnChallenge = (context, _) =>
                {
                    context.StatusCode = StatusCodes.Status403Forbidden;
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var key = host.CreateKey("key-1");
        host.MakeUnreachable();
        var token = await host.IssueAsync(key, CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheAuthorityIsUnreachableAndOnChallengeHandlesTheResponse_WritesNothing()
    {
        await using var host = await AuthorityTestHost.StartAsync(
            options =>
                options.Events.OnChallenge = (context, _) =>
                {
                    context.Response.StatusCode = StatusCodes.Status418ImATeapot;
                    context.HandleResponse();
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var key = host.CreateKey("key-1");
        host.MakeUnreachable();
        var token = await host.IssueAsync(key, CancellationToken.None);

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(StatusCodes.Status418ImATeapot, (int)response.StatusCode);
        Assert.Empty(await response.Content.ReadAsStringAsync(CancellationToken.None));
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheReplayCacheCannotAnswer_Answers503WithItsCode()
    {
        await using var host = await BearerTestHost.StartAsync(
            options => options.ValidationParameters.ValidateTokenReplay(),
            services => services.AddSingleton<IReplayCache, ThrowingReplayCache>(),
            CancellationToken.None
        );
        var token = await host.IssueAsync(
            new Dictionary<string, object> { ["jti"] = "token-1" },
            CancellationToken.None
        );

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
        Assert.Equal(
            """{"title":"Service Unavailable","status":503,"code":"replay_cache_unavailable"}""",
            await response.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task HandleChallengeAsync_WhenTheStatusListCannotBeRead_Answers503WithItsCode()
    {
        var listParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }.ValidateStatusListToken("https://issuer.example");
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.ValidationParameters.ValidateTokenStatus(
                    new ThrowingStatusListTokenResolver(),
                    listParameters
                ),
            CancellationToken.None
        );
        var token = await host.IssueAsync(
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

        using var response = await host.GetAsync("/orders", token, CancellationToken.None);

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
        await using var host = await BearerTestHost.StartAsync(_ => { }, CancellationToken.None);
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/admin", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(response.Headers.Contains(WwwAuthenticate));
    }

    [Fact]
    public async Task HandleForbiddenAsync_WhenOnForbiddenHandlesTheResponse_SendsItsAnswer()
    {
        await using var host = await BearerTestHost.StartAsync(
            options =>
                options.Events.OnForbidden = (context, _) =>
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    context.Response.Headers.WWWAuthenticate =
                        "Bearer error=\"insufficient_scope\"";
                    context.HandleResponse();
                    return ValueTask.CompletedTask;
                },
            CancellationToken.None
        );
        var token = await host.IssueAsync(CancellationToken.None);

        using var response = await host.GetAsync("/admin", token, CancellationToken.None);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(
            ["Bearer error=\"insufficient_scope\""],
            response.Headers.GetValues(WwwAuthenticate)
        );
    }

    #endregion

    /// <summary>
    /// Events that record which of their overridden methods ran, and the failure code of a refused token.
    /// </summary>
    private sealed class RecordingEvents : JwtAuthenticationEvents
    {
        public List<string> Raised { get; } = [];

        public string? FailureCode { get; private set; }

        public override ValueTask TokenValidatedAsync(
            JwtTokenValidatedContext context,
            CancellationToken cancellationToken
        )
        {
            Raised.Add("TokenValidated");
            return base.TokenValidatedAsync(context, cancellationToken);
        }

        public override ValueTask AuthenticationFailedAsync(
            JwtAuthenticationFailedContext context,
            CancellationToken cancellationToken
        )
        {
            Raised.Add("AuthenticationFailed");
            FailureCode = context.ValidationResult.FailureCode;
            return base.AuthenticationFailedAsync(context, cancellationToken);
        }
    }
}
