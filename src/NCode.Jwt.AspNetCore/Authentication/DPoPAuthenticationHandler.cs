// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using NCode.Jose.DPoP;
using NCode.Jwt.AspNetCore.Logging;
using NCode.Jwt.Claims;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore.Authentication;

// See ADR-1640.
/// <summary>
/// Authenticates a request by validating the DPoP-bound access token of its <c>Authorization</c> header with the JWT
/// validator, then the proof of its <c>DPoP</c> header with the request validator.
/// </summary>
/// <param name="options">The monitor of the scheme's options.</param>
/// <param name="logger">The factory of the scheme's logger.</param>
/// <param name="encoder">The URL encoder.</param>
/// <param name="validator">The JWT validator that validates each access token.</param>
/// <param name="requestValidator">The request validator that validates each proof.</param>
internal sealed class DPoPAuthenticationHandler(
    IOptionsMonitor<DPoPAuthenticationOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IJwtValidator validator,
    IDPoPRequestValidator requestValidator
) : AuthenticationHandler<DPoPAuthenticationOptions>(options, logger, encoder)
{
    /// <summary>
    /// The name of the authentication scheme in an <c>Authorization</c> header and a challenge.
    /// </summary>
    private const string SchemeName = "DPoP";

    /// <summary>
    /// The name of the request header that carries the proof.
    /// </summary>
    private const string ProofHeaderName = "DPoP";

    /// <summary>
    /// The name of the response header that carries the server's nonce.
    /// </summary>
    private const string NonceHeaderName = "DPoP-Nonce";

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
    /// Gets the JWT validator that validates each access token.
    /// </summary>
    private IJwtValidator Validator { get; } = validator;

    /// <summary>
    /// Gets the request validator that validates each proof.
    /// </summary>
    private IDPoPRequestValidator RequestValidator { get; } = requestValidator;

    /// <summary>
    /// Gets or sets whether the <c>Authorization</c> header of the request is malformed.
    /// </summary>
    private bool HeaderMalformed { get; set; }

    /// <summary>
    /// Gets or sets the <c>error</c> of the challenge to a refused proof, or <see langword="null"/> when no proof was
    /// refused.
    /// </summary>
    private string? ProofError { get; set; }

    /// <summary>
    /// Gets or sets the failure code of a request that an outage of the key source, the replay cache, the nonce
    /// service or a status list failed, or <see langword="null"/> when no outage failed the request.
    /// </summary>
    private string? OutageCode { get; set; }

    /// <summary>
    /// Gets or sets the nonce the request validator returned, or <see langword="null"/> when it returned none.
    /// </summary>
    private string? Nonce { get; set; }

    /// <summary>
    /// Gets the events the scheme raises.
    /// </summary>
    private new DPoPAuthenticationEvents Events =>
        base.Events as DPoPAuthenticationEvents
        ?? throw new InvalidOperationException(DPoPAuthenticationOptions.WrongEventsMessage);

    /// <inheritdoc />
    protected override Task<object> CreateEventsAsync()
    {
        object events = new DPoPAuthenticationEvents();
        return Task.FromResult(events);
    }

    /// <inheritdoc />
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var cancellationToken = Context.RequestAborted;

        var authorization = Request.Headers.Authorization;
        var status = BearerTokenReader.Read(authorization, SchemeName, out var token);
        switch (status)
        {
            case BearerTokenStatus.None:
                return AuthenticateResult.NoResult();
            case BearerTokenStatus.Malformed:
                HeaderMalformed = true;
                Logger.AuthorizationHeaderMalformed(Scheme.Name);
                return AuthenticateResult.Fail("The Authorization header is malformed.");
        }

        var proofs = Request.Headers[ProofHeaderName];
        var proof = proofs.Count == 1 ? proofs[0] : null;
        if (string.IsNullOrEmpty(proof))
        {
            var noProof = new DPoPAuthenticationFailedContext(
                Context,
                Scheme,
                Options,
                DPoPValidationFailureCodes.InvalidProof
            );
            return await FailProofAsync(noProof, null, cancellationToken);
        }

        var parameters = Options.ValidationParameters;
        var result = await Validator.ValidateAsync(token, parameters, cancellationToken);
        if (!result.IsValid)
            return await FailTokenAsync(
                result,
                result.FailureCode,
                result.Exception,
                cancellationToken
            );

        var proofResult = await ValidateProofAsync(proof, token, result, cancellationToken);
        Nonce = proofResult.Nonce;
        if (!proofResult.IsValid)
        {
            var failed = new DPoPAuthenticationFailedContext(
                Context,
                Scheme,
                Options,
                proofResult.FailureCode
            )
            {
                ValidationResult = result,
                ProofValidationResult = proofResult,
            };
            return await FailProofAsync(failed, proofResult.Exception, cancellationToken);
        }

        var succeeded = await SucceedAsync(token, result, proofResult, cancellationToken);
        if (succeeded.Succeeded && Nonce is { } nonce)
            WriteNonce(nonce);

        return succeeded;
    }

    /// <summary>
    /// Validates the proof of the request against the request, the access token and the key it is bound to.
    /// </summary>
    /// <param name="proof">The compact proof from the <c>DPoP</c> request header.</param>
    /// <param name="token">The validated access token.</param>
    /// <param name="result">The successful validation result of the access token.</param>
    /// <param name="cancellationToken">The token that cancels the work.</param>
    /// <returns>The result of the request validator.</returns>
    private async ValueTask<DPoPRequestValidationResult> ValidateProofAsync(
        string proof,
        string token,
        JwtValidationResult result,
        CancellationToken cancellationToken
    )
    {
        // Behind a proxy, the forwarded headers middleware sets the scheme, the host and the path base.
        var httpUri = UriHelper.BuildAbsolute(
            Request.Scheme,
            Request.Host,
            Request.PathBase,
            Request.Path
        );

        string? thumbprint = null;
        if (result.DecodedJwt is { } decodedJwt)
            thumbprint = decodedJwt.Payload.GetConfirmationJwkThumbprint();

        var proofParameters = new DPoPProofValidationParameters
        {
            HttpMethod = Request.Method,
            HttpUri = httpUri,
            AllowedAlgorithms = Options.ProofAlgorithms ?? [],
            Lifetime = Options.ProofLifetime,
            AccessToken = token,
        };
        var requestParameters = new DPoPRequestValidationParameters
        {
            Proof = proofParameters,
            RequireNonce = Options.RequireNonce,
            ExpectedJwkThumbprint = thumbprint,
        };
        return await RequestValidator.ValidateAsync(proof, requestParameters, cancellationToken);
    }

    /// <summary>
    /// Logs a refused access token, raises <c>OnAuthenticationFailed</c> and fails the authentication.
    /// </summary>
    /// <param name="result">The failed validation result of the access token.</param>
    /// <param name="failureCode">The code of the failure.</param>
    /// <param name="exception">The exception that explains the failure.</param>
    /// <param name="cancellationToken">The token that cancels the work.</param>
    /// <returns>The failed authentication result.</returns>
    private async ValueTask<AuthenticateResult> FailTokenAsync(
        JwtValidationResult result,
        string failureCode,
        Exception exception,
        CancellationToken cancellationToken
    )
    {
        // The validator reports a cancelled operation as a failed token, and a request the client aborted is no
        // refused token: it is rethrown.
        cancellationToken.ThrowIfCancellationRequested();
        Logger.DPoPTokenRefused(Scheme.Name, failureCode, exception);
        if (KeySourceOutage.IsOutage(failureCode, exception))
            OutageCode = failureCode;

        var failed = new DPoPAuthenticationFailedContext(Context, Scheme, Options, failureCode)
        {
            ValidationResult = result,
        };
        await Events.AuthenticationFailedAsync(failed, cancellationToken);
        return AuthenticateResult.Fail(exception);
    }

    /// <summary>
    /// Logs a refused proof, raises <c>OnAuthenticationFailed</c> and fails the authentication.
    /// </summary>
    /// <param name="failed">The context of the failure.</param>
    /// <param name="exception">The exception that explains the failure, or <see langword="null"/> when none does.</param>
    /// <param name="cancellationToken">The token that cancels the work.</param>
    /// <returns>The failed authentication result.</returns>
    private async ValueTask<AuthenticateResult> FailProofAsync(
        DPoPAuthenticationFailedContext failed,
        Exception? exception,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        var failureCode = failed.FailureCode;
        Logger.DPoPProofRefused(Scheme.Name, failureCode, exception);
        if (KeySourceOutage.IsOutage(failureCode, exception))
            OutageCode = failureCode;
        else
            ProofError = GetProofError(failureCode);

        await Events.AuthenticationFailedAsync(failed, cancellationToken);
        if (exception is not null)
            return AuthenticateResult.Fail(exception);

        return AuthenticateResult.Fail("The DPoP proof is refused.");
    }

    /// <summary>
    /// Gets the <c>error</c> of the challenge to a proof that failed with a code.
    /// </summary>
    /// <param name="failureCode">The code of the failure.</param>
    /// <returns>The error of the challenge.</returns>
    private static string GetProofError(string failureCode)
    {
        if (
            string.Equals(
                failureCode,
                DPoPValidationFailureCodes.BindingMismatch,
                StringComparison.Ordinal
            )
        )
            return InvalidToken;

        if (
            string.Equals(
                failureCode,
                DPoPValidationFailureCodes.UseNonce,
                StringComparison.Ordinal
            )
        )
            return DPoPValidationFailureCodes.UseNonce;

        return DPoPValidationFailureCodes.InvalidProof;
    }

    /// <summary>
    /// Builds the principal of a validated token, raises <c>OnTokenValidated</c> and makes the result.
    /// </summary>
    /// <param name="token">The validated access token.</param>
    /// <param name="result">The successful validation result of the access token.</param>
    /// <param name="proofResult">The successful validation result of the proof.</param>
    /// <param name="cancellationToken">The token that cancels the work.</param>
    /// <returns>The authentication result.</returns>
    private async ValueTask<AuthenticateResult> SucceedAsync(
        string token,
        JwtValidationResult result,
        DPoPRequestValidationResult proofResult,
        CancellationToken cancellationToken
    )
    {
        var identity = await result.GetClaimsIdentityAsync(cancellationToken);
        var validated = new DPoPTokenValidatedContext(Context, Scheme, Options, result, proofResult)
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

    /// <summary>
    /// Writes the nonce in the <c>DPoP-Nonce</c> header, with <c>Cache-Control: no-store</c>, unless the response has
    /// started.
    /// </summary>
    /// <param name="nonce">The nonce to send.</param>
    private void WriteNonce(string nonce)
    {
        if (Response.HasStarted)
            return;

        Response.Headers[NonceHeaderName] = nonce;
        Response.Headers.CacheControl = CacheControlHeaderValue.NoStoreString;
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
        var challenge = new DPoPChallengeContext(Context, Scheme, Options, properties)
        {
            AuthenticateFailure = failure,
            Error =
                failure is null || OutageCode is not null ? null
                : HeaderMalformed ? InvalidRequest
                : ProofError ?? InvalidToken,
            StatusCode =
                OutageCode is not null ? StatusCodes.Status503ServiceUnavailable
                : HeaderMalformed ? StatusCodes.Status400BadRequest
                : StatusCodes.Status401Unauthorized,
            Nonce = Nonce,
        };
        await Events.ChallengeAsync(challenge, Context.RequestAborted);
        if (challenge.Handled)
            return;

        Response.StatusCode = challenge.StatusCode;
        if (challenge.Nonce is { } nonce)
            WriteNonce(nonce);

        if (
            OutageCode is not null
            && challenge.StatusCode == StatusCodes.Status503ServiceUnavailable
        )
        {
            // An outage of the key source, the replay cache, the nonce service or a status list is no refused
            // credential: it gets no challenge, and its code rides in a problem details body.
            await KeySourceOutage.WriteProblemAsync(Response, OutageCode, Context.RequestAborted);
            return;
        }

        var wwwAuthenticate = FormatChallenge(challenge.Error);
        Response.Headers.Append(HeaderNames.WWWAuthenticate, wwwAuthenticate);
    }

    /// <summary>
    /// Formats the <c>WWW-Authenticate</c> value of a challenge, which lists the proof algorithms as <c>algs</c>.
    /// </summary>
    /// <param name="error">The <c>error</c> of the challenge, or <see langword="null"/> or empty for none.</param>
    /// <returns>The challenge.</returns>
    private string FormatChallenge(string? error)
    {
        var algorithms = string.Join(' ', Options.ProofAlgorithms ?? []);
        return string.IsNullOrEmpty(error)
            ? $"{SchemeName} algs=\"{algorithms}\""
            : $"{SchemeName} error=\"{error}\", algs=\"{algorithms}\"";
    }

    /// <inheritdoc />
    protected override async Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        var forbidden = new DPoPForbiddenContext(Context, Scheme, Options, properties);
        await Events.ForbiddenAsync(forbidden, Context.RequestAborted);
        if (forbidden.Handled)
            return;

        Response.StatusCode = StatusCodes.Status403Forbidden;
    }
}
