// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace NCode.Jwt.AspNetCore;

/// <summary>
/// Provides the context of the <c>OnMessageReceived</c> event, which runs before the scheme reads the
/// <c>Authorization</c> header. The host supplies the token, or ends the authentication with no result or a failure,
/// but never with a success.
/// </summary>
/// <param name="context">The <c>HttpContext</c> of the request.</param>
/// <param name="scheme">The <c>AuthenticationScheme</c> that handles the request.</param>
/// <param name="options">The <see cref="JwtAuthenticationOptions"/> of the scheme.</param>
/// <seealso href="/guides/authenticate-bearer-tokens/"/>
[PublicAPI]
public sealed class JwtMessageReceivedContext(
    HttpContext context,
    AuthenticationScheme scheme,
    JwtAuthenticationOptions options
) : PropertiesContext<JwtAuthenticationOptions>(context, scheme, options, properties: null)
{
    /// <summary>
    /// Gets or sets the bearer token. When it is set, the scheme doesn't read the <c>Authorization</c> header.
    /// </summary>
    public string? Token { get; set; }

    /// <summary>
    /// Gets the result the event ended the authentication with, or <see langword="null"/> when it didn't.
    /// </summary>
    public AuthenticateResult? Result { get; private set; }

    /// <summary>
    /// Ends the authentication with no result, so another scheme can take the request.
    /// </summary>
    public void NoResult() => Result = AuthenticateResult.NoResult();

    /// <summary>
    /// Ends the authentication with a failure.
    /// </summary>
    /// <param name="failure">The <see cref="Exception"/> that caused the failure.</param>
    public void Fail(Exception failure) => Result = AuthenticateResult.Fail(failure);
}
