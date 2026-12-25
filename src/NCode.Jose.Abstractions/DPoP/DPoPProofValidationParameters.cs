// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// Contains the request and policy a DPoP proof is validated against (RFC 9449 §4.3).
/// </summary>
/// <seealso href="/guides/validate-dpop-proofs/"/>
// See ADR-1686.
[PublicAPI]
public sealed class DPoPProofValidationParameters
{
    /// <summary>
    /// Gets the HTTP method of the request, which the proof's <c>htm</c> claim must equal.
    /// </summary>
    public required string HttpMethod { get; init; }

    /// <summary>
    /// Gets the HTTP URI of the request, which the proof's <c>htu</c> claim must equal, ignoring the query and fragment
    /// of both and the userinfo of this URI. A proof whose <c>htu</c> claim carries userinfo is refused.
    /// </summary>
    public required string HttpUri { get; init; }

    /// <summary>
    /// Gets the JWS <c>alg</c> values the proof may be signed with. Only asymmetric signature algorithms are ever
    /// accepted, whatever this set contains. The collection is copied when it is set.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public required IReadOnlyCollection<string> AllowedAlgorithms
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    }

    /// <summary>
    /// Gets how far the proof's <c>iat</c> claim may lie from the current time, in either direction. It must not be
    /// negative: a negative lifetime is refused with an <see cref="ArgumentException"/> before the proof is read.
    /// </summary>
    public required TimeSpan Lifetime { get; init; }

    /// <summary>
    /// Gets the access token the proof accompanies at a protected resource, if any; when set, the proof's <c>ath</c>
    /// claim must equal its base64url SHA-256 hash.
    /// </summary>
    public string? AccessToken { get; init; }
}
