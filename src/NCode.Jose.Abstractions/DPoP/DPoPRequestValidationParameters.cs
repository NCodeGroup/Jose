// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// Contains the request, the policy and the state-dependent expectations a DPoP proof is validated against.
/// </summary>
/// <seealso href="/guides/validate-dpop-proofs/"/>
// See ADR-1627 decisions 1 to 4.
[PublicAPI]
public sealed class DPoPRequestValidationParameters
{
    /// <summary>
    /// Gets the request and policy the proof itself is validated against.
    /// </summary>
    public required DPoPProofValidationParameters Proof { get; init; }

    /// <summary>
    /// Gets a value indicating whether the proof must carry the server's current nonce. While <see langword="false"/>,
    /// the proof's <c>nonce</c> is not checked. The default value is <see langword="false"/>.
    /// </summary>
    public bool RequireNonce { get; init; }

    /// <summary>
    /// Gets the base64url JWK SHA-256 thumbprint the request is bound to, such as an access token's <c>cnf.jkt</c> or
    /// a <c>dpop_jkt</c>, or <see langword="null"/> when the request is bound to no key. A proof that accompanies an
    /// access token must have one.
    /// </summary>
    public string? ExpectedJwkThumbprint { get; init; }

    /// <summary>
    /// Gets the partition, such as a tenant, whose nonces the proof's <c>nonce</c> is checked against and whose replay
    /// entries the proof is recorded in, or <see langword="null"/> for the unpartitioned nonce service and replay
    /// cache. The default value is <see langword="null"/>.
    /// </summary>
    // See ADR-1716.
    public string? Partition { get; init; }
}
