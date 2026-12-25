// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the optional values of a request object's validation: whether a token without the
/// <c>oauth-authz-req+jwt</c> type is accepted, and the longest lifetime a request object may have.
/// </summary>
/// <seealso href="/guides/secure-authorization-requests-and-responses/"/>
// See ADR-1643 decision 2 and ADR-1645 decision 4.
[PublicAPI]
public sealed class ValidateRequestObjectOptions
{
    /// <summary>
    /// Gets or sets a value that indicates whether an untyped request object is accepted, <see langword="false"/> by
    /// default. An untyped request object is one without a <c>typ</c> header, or one typed <c>JWT</c> or
    /// <c>application/jwt</c>, as clients that predate <c>RFC 9101</c> write. When it is <see langword="false"/>, the
    /// <c>typ</c> header must be <c>oauth-authz-req+jwt</c>.
    /// </summary>
    public bool AllowUntypedToken { get; set; }

    /// <summary>
    /// Gets or sets the longest lifetime a request object may have, or <see langword="null"/> (the default) for no
    /// maximum. When it is set, the <c>exp</c> claim is required. The lifetime runs from the earlier of the
    /// <c>iat</c> and <c>nbf</c> claims to the <c>exp</c> claim, or from the time of the validation when the request
    /// object carries neither, as <see cref="ValidateClientAssertionOptions.MaxLifetime"/> measures it. It must be
    /// positive.
    /// </summary>
    public TimeSpan? MaxLifetime { get; set; }
}
