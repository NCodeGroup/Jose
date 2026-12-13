// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace NCode.Jwt.AspNetCore;

// See ADR-1640 decision 8.

/// <summary>
/// Provides the context of the <c>OnForbidden</c> event, which runs before the scheme answers 403. The host may write
/// the answer itself, such as with <c>error="insufficient_scope"</c>.
/// </summary>
/// <param name="context">The <see cref="HttpContext"/> of the request.</param>
/// <param name="scheme">The <see cref="AuthenticationScheme"/> that handles the request.</param>
/// <param name="options">The <see cref="DPoPAuthenticationOptions"/> of the scheme.</param>
/// <param name="properties">The <see cref="AuthenticationProperties"/> of the forbid.</param>
[PublicAPI]
public sealed class DPoPForbiddenContext(
    HttpContext context,
    AuthenticationScheme scheme,
    DPoPAuthenticationOptions options,
    AuthenticationProperties properties
) : PropertiesContext<DPoPAuthenticationOptions>(context, scheme, options, properties)
{
    /// <summary>
    /// Gets a value indicating whether the event wrote the answer, so the scheme writes nothing.
    /// </summary>
    public bool Handled { get; private set; }

    /// <summary>
    /// Marks the answer as written by the event, so the scheme writes nothing.
    /// </summary>
    public void HandleResponse() => Handled = true;
}
