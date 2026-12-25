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
/// Provides the context of the <c>OnTokenValidated</c> event, which runs once the access token and its proof are
/// accepted and the principal is made. The host may replace the principal or fail the authentication.
/// </summary>
/// <param name="context">The <c>HttpContext</c> of the request.</param>
/// <param name="scheme">The <c>AuthenticationScheme</c> that handles the request.</param>
/// <param name="options">The <see cref="DPoPAuthenticationOptions"/> of the scheme.</param>
/// <param name="validationResult">The <see cref="JwtValidationResult"/> of the accepted token.</param>
/// <param name="proofValidationResult">The <see cref="DPoPRequestValidationResult"/> of the accepted proof.</param>
/// <seealso href="/guides/authenticate-dpop-bound-tokens/"/>
[PublicAPI]
public sealed class DPoPTokenValidatedContext(
    HttpContext context,
    AuthenticationScheme scheme,
    DPoPAuthenticationOptions options,
    JwtValidationResult validationResult,
    DPoPRequestValidationResult proofValidationResult
) : ResultContext<DPoPAuthenticationOptions>(context, scheme, options)
{
    /// <summary>
    /// Gets the result the validator returned for the token.
    /// </summary>
    public JwtValidationResult ValidationResult { get; } = validationResult;

    /// <summary>
    /// Gets the result the request validator returned for the proof.
    /// </summary>
    public DPoPRequestValidationResult ProofValidationResult { get; } = proofValidationResult;
}
