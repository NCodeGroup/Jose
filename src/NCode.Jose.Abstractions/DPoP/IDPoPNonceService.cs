// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// Issues, rotates, and checks the nonces a server asks DPoP proofs to carry (RFC 9449 §8). A host of several instances
/// registers its own service over shared state.
/// </summary>
/// <remarks>
/// An application that declares a type of its own named <c>IDPoPNonceService</c> must keep the two apart. In the
/// namespace that declares the application's type, or one nested in it, the name means the application's type even
/// with <c>using NCode.Jose.DPoP;</c>, and the compiler reports nothing, so a service registered under that name
/// doesn't replace the in-memory one <c>AddJoseLibrary</c> registers. Elsewhere, with both namespaces imported, the
/// name is ambiguous (CS0104). Refer to this type through a using alias of another name, such as
/// <c>using JoseNonceService = NCode.Jose.DPoP.IDPoPNonceService;</c>, or by its full name.
/// </remarks>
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
