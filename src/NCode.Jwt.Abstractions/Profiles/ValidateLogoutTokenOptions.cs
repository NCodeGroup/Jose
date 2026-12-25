// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using JetBrains.Annotations;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the optional values of a logout token's validation: whether a token without the <c>logout+jwt</c> type is
/// accepted, and the audiences that its <c>aud</c> claim may hold beside the client.
/// </summary>
/// <seealso href="/guides/issue-and-validate-security-event-tokens/"/>
// See ADR-1643 decision 2, ADR-1645 decision 4 and ADR-1686.
[PublicAPI]
public sealed class ValidateLogoutTokenOptions
{
    /// <summary>
    /// Gets or sets a value that indicates whether an untyped token is accepted, <see langword="false"/> by default.
    /// An untyped token is one without a <c>typ</c> header, or one typed <c>JWT</c>. When it is
    /// <see langword="false"/>, the <c>typ</c> header must be <c>logout+jwt</c>.
    /// </summary>
    public bool AllowUntypedToken { get; set; }

    /// <summary>
    /// Gets or sets the audiences that the token's <c>aud</c> claim may hold beside the client, or
    /// <see langword="null"/> (the default) for none. The collection is copied when it is set.
    /// </summary>
    public IReadOnlyCollection<string>? TrustedAudiences
    {
        get;
        set => field = value?.ToImmutableArray();
    }
}
