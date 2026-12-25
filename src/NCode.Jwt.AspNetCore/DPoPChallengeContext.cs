// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace NCode.Jwt.AspNetCore;

// See ADR-1640 decisions 6 to 8.

/// <summary>
/// Provides the context of the <c>OnChallenge</c> event, which runs before the scheme writes its challenge. The host
/// may change the error, the status code and the nonce, or write the answer itself.
/// </summary>
/// <param name="context">The <c>HttpContext</c> of the request.</param>
/// <param name="scheme">The <c>AuthenticationScheme</c> that handles the request.</param>
/// <param name="options">The <see cref="DPoPAuthenticationOptions"/> of the scheme.</param>
/// <param name="properties">The <c>AuthenticationProperties</c> of the challenge.</param>
/// <seealso href="/guides/authenticate-dpop-bound-tokens/"/>
[PublicAPI]
public sealed class DPoPChallengeContext(
    HttpContext context,
    AuthenticationScheme scheme,
    DPoPAuthenticationOptions options,
    AuthenticationProperties properties
) : PropertiesContext<DPoPAuthenticationOptions>(context, scheme, options, properties)
{
    /// <summary>
    /// Gets the failure of the authentication, or <see langword="null"/> when the request carried no token.
    /// </summary>
    public Exception? AuthenticateFailure { get; init; }

    /// <summary>
    /// Gets or sets the <c>error</c> of the challenge: <c>invalid_token</c> for a failed token,
    /// <c>invalid_dpop_proof</c> for a failed proof, <c>use_dpop_nonce</c> for a proof that needs the server's nonce,
    /// <c>invalid_request</c> for a malformed header, or <see langword="null"/> for no token, which gets <c>DPoP</c>
    /// and its <c>algs</c> alone, and for an outage, which gets no challenge.
    /// </summary>
    public string? Error { get; set; }

    /// <summary>
    /// Gets or sets the status code of the challenge: 400 for a malformed header, 503 for an outage of the key source,
    /// the replay cache, the nonce service or a status list, which gets a problem details body with its failure code
    /// instead of a challenge, else 401.
    /// </summary>
    public int StatusCode { get; set; }

    /// <summary>
    /// Gets or sets the nonce the answer sends in its <c>DPoP-Nonce</c> header, with <c>Cache-Control: no-store</c>, or
    /// <see langword="null"/> for none.
    /// </summary>
    public string? Nonce { get; set; }

    /// <summary>
    /// Gets a value indicating whether the event wrote the answer, so the scheme writes nothing.
    /// </summary>
    public bool Handled { get; private set; }

    /// <summary>
    /// Marks the answer as written by the event, so the scheme writes nothing.
    /// </summary>
    public void HandleResponse() => Handled = true;
}
