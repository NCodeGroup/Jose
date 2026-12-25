// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using NCode.Jose.DPoP;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore;

// See ADR-1640 decision 8.

/// <summary>
/// Provides the context of the <c>OnAuthenticationFailed</c> event, which runs once the validator refused the access
/// token or the request validator refused its proof. The host reads the <see cref="FailureCode"/> and the results, and
/// the authentication fails whatever the event does.
/// </summary>
/// <param name="context">The <c>HttpContext</c> of the request.</param>
/// <param name="scheme">The <c>AuthenticationScheme</c> that handles the request.</param>
/// <param name="options">The <see cref="DPoPAuthenticationOptions"/> of the scheme.</param>
/// <param name="failureCode">The code of the failure.</param>
/// <seealso href="/guides/authenticate-dpop-bound-tokens/"/>
[PublicAPI]
public sealed class DPoPAuthenticationFailedContext(
    HttpContext context,
    AuthenticationScheme scheme,
    DPoPAuthenticationOptions options,
    string failureCode
) : BaseContext<DPoPAuthenticationOptions>(context, scheme, options)
{
    /// <summary>
    /// Gets the code of the failure: the failure code of the token or of the proof, or
    /// <see cref="DPoPValidationFailureCodes.InvalidProof"/> when the request has no proof or two.
    /// </summary>
    public string FailureCode { get; } = failureCode;

    /// <summary>
    /// Gets the result the validator returned for the token, or <see langword="null"/> when the request failed before
    /// the token was validated.
    /// </summary>
    public JwtValidationResult? ValidationResult { get; init; }

    /// <summary>
    /// Gets the result the request validator returned for the proof, or <see langword="null"/> when the request failed
    /// before the proof was validated.
    /// </summary>
    public DPoPRequestValidationResult? ProofValidationResult { get; init; }
}
