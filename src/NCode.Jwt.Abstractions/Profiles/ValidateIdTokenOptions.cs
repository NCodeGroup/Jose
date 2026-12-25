// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using JetBrains.Annotations;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the optional values of an OpenID Connect ID token's validation, such as the <c>nonce</c> the client sent
/// and the access token and the authorization code whose hashes the token carries.
/// </summary>
/// <seealso href="/guides/validate-id-tokens/"/>
// See ADR-1643 decision 2, ADR-1646 decision 2 and ADR-1686.
[PublicAPI]
public sealed class ValidateIdTokenOptions
{
    /// <summary>
    /// Gets or sets the <c>nonce</c> the client sent in the authentication request, which the token's <c>nonce</c>
    /// claim must equal, or <see langword="null"/> (the default) to leave the claim unchecked.
    /// </summary>
    public string? Nonce { get; set; }

    /// <summary>
    /// Gets or sets the longest time since the end user authenticated, as the <c>max_age</c> request parameter asks,
    /// or <see langword="null"/> (the default) for no maximum. When it is set, the token must carry an
    /// <c>auth_time</c> claim.
    /// </summary>
    public TimeSpan? MaxAge { get; set; }

    /// <summary>
    /// Gets or sets the <c>acr</c> values the token's <c>acr</c> claim may hold, or <see langword="null"/> (the
    /// default) to accept any. The collection is copied when it is set.
    /// </summary>
    public IReadOnlyCollection<string>? AcceptedAcrValues
    {
        get;
        set => field = value?.ToImmutableArray();
    }

    /// <summary>
    /// Gets or sets the audiences that the token's <c>aud</c> claim may hold beside the client, or
    /// <see langword="null"/> (the default) for none. The collection is copied when it is set.
    /// </summary>
    public IReadOnlyCollection<string>? TrustedAudiences
    {
        get;
        set => field = value?.ToImmutableArray();
    }

    /// <summary>
    /// Gets or sets the access token that the token's <c>at_hash</c> claim must hash, or <see langword="null"/> (the
    /// default) to leave the claim unchecked.
    /// </summary>
    public string? AccessToken { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the token must carry an <c>at_hash</c> claim. The default is
    /// <see langword="false"/>. Setting it requires <see cref="AccessToken"/>.
    /// </summary>
    public bool RequireAccessTokenHash { get; set; }

    /// <summary>
    /// Gets or sets the authorization code that the token's <c>c_hash</c> claim must hash, or
    /// <see langword="null"/> (the default) to leave the claim unchecked.
    /// </summary>
    public string? AuthorizationCode { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the token must carry a <c>c_hash</c> claim. The default is
    /// <see langword="false"/>. Setting it requires <see cref="AuthorizationCode"/>.
    /// </summary>
    public bool RequireCodeHash { get; set; }
}
