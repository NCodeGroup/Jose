// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace NCode.Jwt.AspNetCore;

/// <summary>
/// Provides the context of the <c>OnChallenge</c> event, which runs before the scheme writes its challenge. The host
/// may change the error and the status code, or write the answer itself.
/// </summary>
/// <param name="context">The <c>HttpContext</c> of the request.</param>
/// <param name="scheme">The <c>AuthenticationScheme</c> that handles the request.</param>
/// <param name="options">The <see cref="JwtAuthenticationOptions"/> of the scheme.</param>
/// <param name="properties">The <c>AuthenticationProperties</c> of the challenge.</param>
/// <seealso href="/guides/authenticate-bearer-tokens/"/>
[PublicAPI]
public sealed class JwtChallengeContext(
    HttpContext context,
    AuthenticationScheme scheme,
    JwtAuthenticationOptions options,
    AuthenticationProperties properties
) : PropertiesContext<JwtAuthenticationOptions>(context, scheme, options, properties)
{
    /// <summary>
    /// Gets the failure of the authentication, or <see langword="null"/> when the request carried no token.
    /// </summary>
    public Exception? AuthenticateFailure { get; init; }

    /// <summary>
    /// Gets or sets the <c>error</c> of the challenge: <c>invalid_token</c> for a failed token,
    /// <c>invalid_request</c> for a malformed header, or <see langword="null"/> for no token, which gets
    /// <c>Bearer</c> alone, and for a token that an outage of the key source, the replay cache or a status list
    /// failed, which gets no challenge.
    /// </summary>
    public string? Error { get; set; }

    /// <summary>
    /// Gets or sets the status code of the challenge: 400 for a malformed header, 503 for a token that an outage of
    /// the key source, the replay cache or a status list failed, such as an unreachable authority, which gets a
    /// problem details body with its failure code instead of a challenge, else 401.
    /// </summary>
    public int StatusCode { get; set; }

    /// <summary>
    /// Gets a value indicating whether the event wrote the answer, so the scheme writes nothing.
    /// </summary>
    public bool Handled { get; private set; }

    /// <summary>
    /// Marks the answer as written by the event, so the scheme writes nothing.
    /// </summary>
    public void HandleResponse() => Handled = true;
}
