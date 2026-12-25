// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.AspNetCore;

// See ADR-1640 decision 2.

/// <summary>
/// Holds the default values of the DPoP authentication scheme.
/// </summary>
/// <seealso href="/guides/authenticate-dpop-bound-tokens/"/>
[PublicAPI]
public static class DPoPAuthenticationDefaults
{
    /// <summary>
    /// The default name of the authentication scheme, <c>DPoP</c>.
    /// </summary>
    public const string AuthenticationScheme = "DPoP";
}
