// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the optional values of a JWT client assertion's validation: whether a token without the
/// <c>client-authentication+jwt</c> type is accepted, and the longest lifetime an assertion may have.
/// </summary>
/// <seealso href="/guides/authenticate-clients-with-jwt-assertions/"/>
// See ADR-1643 decision 2 and ADR-1645 decision 4.
[PublicAPI]
public sealed class ValidateClientAssertionOptions
{
    /// <summary>
    /// Gets or sets a value that indicates whether an untyped assertion is accepted, <see langword="true"/> by
    /// default. An untyped assertion is one without a <c>typ</c> header, or one typed <c>JWT</c>, as clients that
    /// predate <c>RFC 10070</c> write. When it is <see langword="false"/>, the <c>typ</c> header must be
    /// <c>client-authentication+jwt</c>.
    /// </summary>
    public bool AllowUntypedToken { get; set; } = true;

    /// <summary>
    /// Gets or sets the longest lifetime an assertion may have, ten minutes by default. The lifetime runs from the
    /// earlier of the <c>iat</c> and <c>nbf</c> claims to the <c>exp</c> claim, or from the time of the validation
    /// when the assertion carries neither. It must be positive.
    /// </summary>
    public TimeSpan MaxLifetime { get; set; } = TimeSpan.FromMinutes(10);
}
