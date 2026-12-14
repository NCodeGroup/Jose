// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using NCode.Jwt.AspNetCore.Logging;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore.Authentication;

// See ADR-1622, ADR-1623, ADR-1624 and ADR-1632 decision 7.
/// <summary>
/// Authenticates a request by validating the bearer token of its <c>Authorization</c> header with the JWT validator.
/// </summary>
/// <param name="options">The monitor of the scheme's options.</param>
/// <param name="logger">The factory of the scheme's logger.</param>
/// <param name="encoder">The URL encoder.</param>
/// <param name="validator">The JWT validator that validates each token.</param>
internal sealed class JwtAuthenticationHandler(
    IOptionsMonitor<JwtAuthenticationOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IJwtValidator validator
) : AuthenticationHandler<JwtAuthenticationOptions>(options, logger, encoder)
{
    /// <summary>
    /// The name under which the ticket keeps the validated token.
    /// </summary>
    private const string AccessTokenName = "access_token";

    /// <summary>
    /// The error code of a challenge to a malformed <c>Authorization</c> header.
    /// </summary>
    private const string InvalidRequest = "invalid_request";

    /// <summary>
    /// The error code of a challenge to a token that was refused.
    /// </summary>
    private const string InvalidToken = "invalid_token";

    /// <summary>
    /// Gets the JWT validator that validates each token.
    /// </summary>
    private IJwtValidator Validator { get; } = validator;

    /// <summary>
    /// Gets or sets whether the <c>Authorization</c> header of the request is malformed.
    /// </summary>
    private bool HeaderMalformed { get; set; }

    /// <summary>
    /// Gets or sets the failure code of a token that an outage of the key source, the replay cache or a status list
    /// failed, or <see langword="null"/> when no outage failed the token.
    /// </summary>
    private string? OutageCode { get; set; }

    /// <summary>
    /// Gets the events the scheme raises.
    /// </summary>
    private new JwtAuthenticationEvents Events =>
        base.Events as JwtAuthenticationEvents
        ?? throw new InvalidOperationException(JwtAuthenticationOptions.WrongEventsMessage);

    /// <inheritdoc />
    protected override Task<object> CreateEventsAsync()
    {
        object events = new JwtAuthenticationEvents();
        return Task.FromResult(events);
    }

    /// <inheritdoc />
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var cancellationToken = Context.RequestAborted;

        var messageReceived = new JwtMessageReceivedContext(Context, Scheme, Options);
        await Events.MessageReceivedAsync(messageReceived, cancellationToken);
        if (messageReceived.Result is { } eventResult)
            return eventResult;

        var token = messageReceived.Token;
        if (token is null)
        {
            var authorization = Request.Headers.Authorization;
            var status = BearerTokenReader.Read(authorization, out var headerToken);
            switch (status)
            {
                case BearerTokenStatus.None:
                    return AuthenticateResult.NoResult();
                case BearerTokenStatus.Malformed:
                    HeaderMalformed = true;
                    Logger.AuthorizationHeaderMalformed(Scheme.Name);
                    return AuthenticateResult.Fail("The Authorization header is malformed.");
                default:
                    token = headerToken;
                    break;
            }
        }

        var parameters = Options.ValidationParameters;
        var result = await Validator.ValidateAsync(token, parameters, cancellationToken);
        if (!result.IsValid)
        {
            // The validator reports a cancelled operation as a failed token, and a request the client aborted is no
            // refused token: it is rethrown.
            cancellationToken.ThrowIfCancellationRequested();
            Logger.BearerTokenRefused(Scheme.Name, result.FailureCode, result.Exception);
            if (KeySourceOutage.IsOutage(result.FailureCode, result.Exception))
                OutageCode = result.FailureCode;

            var failed = new JwtAuthenticationFailedContext(Context, Scheme, Options, result);
            await Events.AuthenticationFailedAsync(failed, cancellationToken);
            return AuthenticateResult.Fail(result.Exception);
        }

        // A DPoP-bound token is refused as a bearer token (RFC 9449 §7.2).
        var decodedJwt = result.DecodedJwt;
        if (
            decodedJwt is not null
            && ConfirmationReader.ReadJwkThumbprint(decodedJwt.Payload) is not null
        )
        {
            // No OnAuthenticationFailed, which reports a token the validator refused: the validator accepted this one.
            Logger.BoundTokenPresentedAsBearer(Scheme.Name);
            return AuthenticateResult.Fail("A DPoP-bound token was presented as a bearer token.");
        }

        return await SucceedAsync(token, result, cancellationToken);
    }

    /// <summary>
    /// Builds the principal of a validated token, raises <c>OnTokenValidated</c> and makes the result.
    /// </summary>
    /// <param name="token">The validated bearer token.</param>
    /// <param name="result">The successful validation result.</param>
    /// <param name="cancellationToken">The token that cancels the work.</param>
    /// <returns>The authentication result.</returns>
    private async ValueTask<AuthenticateResult> SucceedAsync(
        string token,
        JwtValidationResult result,
        CancellationToken cancellationToken
    )
    {
        var identity = await result.GetClaimsIdentityAsync(cancellationToken);
        var validated = new JwtTokenValidatedContext(Context, Scheme, Options, result)
        {
            Principal = new ClaimsPrincipal(identity),
        };

        if (Options.SaveToken)
        {
            var accessToken = new AuthenticationToken { Name = AccessTokenName, Value = token };
            validated.Properties.StoreTokens([accessToken]);
        }

        await Events.TokenValidatedAsync(validated, cancellationToken);

        if (validated.Result is { } validatedResult)
            return validatedResult;

        if (validated.Principal is not { } principal)
            return AuthenticateResult.NoResult();

        var ticket = new AuthenticationTicket(principal, validated.Properties, Scheme.Name);
        return AuthenticateResult.Success(ticket);
    }

    /// <inheritdoc />
    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        // Another scheme of the request already answered an outage with 503, which carries no challenge. See ADR-1661
        // decision 4.
        if (KeySourceOutage.IsAnswered(Response))
            return;

        var authenticateResult = await HandleAuthenticateOnceSafeAsync();
        var failure = authenticateResult.Failure;
        var challenge = new JwtChallengeContext(Context, Scheme, Options, properties)
        {
            AuthenticateFailure = failure,
            Error =
                failure is null || OutageCode is not null ? null
                : HeaderMalformed ? InvalidRequest
                : InvalidToken,
            StatusCode =
                OutageCode is not null ? StatusCodes.Status503ServiceUnavailable
                : HeaderMalformed ? StatusCodes.Status400BadRequest
                : StatusCodes.Status401Unauthorized,
        };
        await Events.ChallengeAsync(challenge, Context.RequestAborted);
        if (challenge.Handled)
            return;

        Response.StatusCode = challenge.StatusCode;
        if (
            OutageCode is not null
            && challenge.StatusCode == StatusCodes.Status503ServiceUnavailable
        )
        {
            // An outage of the key source, the replay cache or a status list is no refused token: it gets no
            // challenge, and its code rides in a problem details body.
            await KeySourceOutage.WriteProblemAsync(Response, OutageCode, Context.RequestAborted);
            return;
        }

        var wwwAuthenticate = string.IsNullOrEmpty(challenge.Error)
            ? BearerTokenReader.Scheme
            : $"{BearerTokenReader.Scheme} error=\"{challenge.Error}\"";
        Response.Headers.Append(HeaderNames.WWWAuthenticate, wwwAuthenticate);
    }

    /// <inheritdoc />
    protected override async Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        var forbidden = new JwtForbiddenContext(Context, Scheme, Options, properties);
        await Events.ForbiddenAsync(forbidden, Context.RequestAborted);
        if (forbidden.Handled)
            return;

        Response.StatusCode = StatusCodes.Status403Forbidden;
    }
}
