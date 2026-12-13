// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.AspNetCore.Authentication;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore;

/// <summary>
/// Provides the options of the JWT bearer authentication scheme.
/// </summary>
[PublicAPI]
public sealed class JwtAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>
    /// Gets the parameters each bearer token is validated under. The host fails to start unless they state the
    /// signature algorithms, the issuer, the audience and a token lifetime that requires an expiration time.
    /// </summary>
    public JwtValidationParameters ValidationParameters { get; } = new();

    /// <summary>
    /// Gets or sets whether the ticket keeps a validated token as <c>access_token</c>, which
    /// <c>GetTokenAsync</c> reads. The default is <see langword="false"/>.
    /// </summary>
    public bool SaveToken { get; set; }
}
