// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore;

/// <summary>
/// Provides the context of the <c>OnTokenValidated</c> event, which runs once the validator accepted the token and the
/// principal is made. The host may replace the principal or fail the authentication.
/// </summary>
/// <param name="context">The <c>HttpContext</c> of the request.</param>
/// <param name="scheme">The <c>AuthenticationScheme</c> that handles the request.</param>
/// <param name="options">The <see cref="JwtAuthenticationOptions"/> of the scheme.</param>
/// <param name="validationResult">The <see cref="JwtValidationResult"/> of the accepted token.</param>
/// <seealso href="/guides/authenticate-bearer-tokens/"/>
[PublicAPI]
public sealed class JwtTokenValidatedContext(
    HttpContext context,
    AuthenticationScheme scheme,
    JwtAuthenticationOptions options,
    JwtValidationResult validationResult
) : ResultContext<JwtAuthenticationOptions>(context, scheme, options)
{
    /// <summary>
    /// Gets the result the validator returned for the token.
    /// </summary>
    public JwtValidationResult ValidationResult { get; } = validationResult;
}
