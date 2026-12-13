// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// Issues, rotates, and checks the nonces a server asks DPoP proofs to carry (RFC 9449 §8). A host of several instances
/// registers its own service over shared state.
/// </summary>
// See ADR-1631.
[PublicAPI]
public interface IDPoPNonceService
{
    /// <summary>
    /// Gets the nonce a server sends to a client.
    /// </summary>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The current nonce.</returns>
    ValueTask<string> IssueNonceAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Checks the <c>nonce</c> claim of a proof.
    /// </summary>
    /// <param name="nonce">The proof's <c>nonce</c> claim, or <see langword="null"/> when the proof has none.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>Whether the nonce is accepted, and the nonce to send in the response, if any.</returns>
    /// <exception cref="Exception">The service cannot answer, and the request validator then fails closed.</exception>
    ValueTask<DPoPNonceValidationResult> ValidateNonceAsync(
        string? nonce,
        CancellationToken cancellationToken
    );
}
