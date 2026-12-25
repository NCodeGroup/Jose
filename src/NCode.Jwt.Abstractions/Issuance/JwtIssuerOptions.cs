// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Issuance;

/// <summary>
/// Contains the options of the JWT issuer that a host configures, through <c>AddJwtLibrary</c> or
/// <c>Configure&lt;JwtIssuerOptions&gt;</c>, checked when the host starts.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1690 decisions 5 and 6.
[PublicAPI]
public sealed class JwtIssuerOptions
{
    /// <summary>
    /// Gets or sets the lifetime of a token whose parameters set no <c>exp</c> claim and whose
    /// <see cref="JwtIssuanceParameters.EnsureTokenLifetime"/> is <see langword="true"/>: the issuer writes an
    /// <c>exp</c> this long after the token's <c>iat</c>. It must be positive. The default value is 60 minutes.
    /// </summary>
    public TimeSpan DefaultTokenLifetime { get; set; } = TimeSpan.FromMinutes(60);
}
