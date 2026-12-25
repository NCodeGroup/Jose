// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.AspNetCore;

/// <summary>
/// Holds the default values of the JWT bearer authentication scheme.
/// </summary>
/// <seealso href="/guides/authenticate-bearer-tokens/"/>
[PublicAPI]
public static class JwtAuthenticationDefaults
{
    /// <summary>
    /// The default name of the authentication scheme, <c>Bearer</c>.
    /// </summary>
    public const string AuthenticationScheme = "Bearer";
}
