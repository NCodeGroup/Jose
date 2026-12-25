// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore;

/// <summary>
/// Provides the context of the <c>OnAuthenticationFailed</c> event, which runs once the validator refused the token.
/// The host reads its <see cref="JwtValidationResult.FailureCode"/> and <see cref="JwtValidationResult.Exception"/>,
/// and the authentication fails whatever the event does.
/// </summary>
/// <param name="context">The <c>HttpContext</c> of the request.</param>
/// <param name="scheme">The <c>AuthenticationScheme</c> that handles the request.</param>
/// <param name="options">The <see cref="JwtAuthenticationOptions"/> of the scheme.</param>
/// <param name="validationResult">The <see cref="JwtValidationResult"/> of the refused token.</param>
/// <seealso href="/guides/authenticate-bearer-tokens/"/>
[PublicAPI]
public sealed class JwtAuthenticationFailedContext(
    HttpContext context,
    AuthenticationScheme scheme,
    JwtAuthenticationOptions options,
    JwtValidationResult validationResult
) : BaseContext<JwtAuthenticationOptions>(context, scheme, options)
{
    /// <summary>
    /// Gets the result the validator returned for the token.
    /// </summary>
    public JwtValidationResult ValidationResult { get; } = validationResult;
}
