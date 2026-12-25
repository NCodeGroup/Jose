// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// Issues, rotates, and checks the nonces a server asks DPoP proofs to carry (RFC 9449 §8). A host of several instances
/// registers its own service over shared state, and a host that serves several tenants keeps their nonces apart with
/// the partitioned members.
/// </summary>
/// <remarks>
/// An application that declares a type of its own named <c>IDPoPNonceService</c> must keep the two apart. In the
/// namespace that declares the application's type, or one nested in it, the name means the application's type even
/// with <c>using NCode.Jose.DPoP;</c>, and the compiler reports nothing, so a service registered under that name
/// doesn't replace the in-memory one <c>AddJoseLibrary</c> registers. Elsewhere, with both namespaces imported, the
/// name is ambiguous (CS0104). Refer to this type through a using alias of another name, such as
/// <c>using JoseNonceService = NCode.Jose.DPoP.IDPoPNonceService;</c>, or by its full name.
/// </remarks>
/// <seealso href="/guides/validate-dpop-proofs/"/>
// See ADR-1631 and ADR-1716.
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

    /// <summary>
    /// Gets the nonce a server sends to a client in one partition, such as a tenant. The empty partition is the
    /// unpartitioned service. The default implementation serves only the empty partition, so a service a host
    /// registers for several tenants overrides it.
    /// </summary>
    /// <param name="partition">The partition, or the empty string for the unpartitioned service. Take it from a closed
    /// set the host trusts, such as its tenants, never from raw request input.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The current nonce of the partition.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="partition"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">The partition is not empty and the service doesn't partition its
    /// nonces.</exception>
    ValueTask<string> IssueNonceAsync(string partition, CancellationToken cancellationToken)
    {
        ThrowIfNotDefaultPartition(partition);
        return IssueNonceAsync(cancellationToken);
    }

    /// <summary>
    /// Checks the <c>nonce</c> claim of a proof against the nonces of one partition, such as a tenant, so a nonce
    /// issued in another partition is refused. The empty partition is the unpartitioned service. The default
    /// implementation serves only the empty partition, so a service a host registers for several tenants overrides it.
    /// </summary>
    /// <param name="partition">The partition, or the empty string for the unpartitioned service. Take it from a closed
    /// set the host trusts, such as its tenants, never from raw request input.</param>
    /// <param name="nonce">The proof's <c>nonce</c> claim, or <see langword="null"/> when the proof has none.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>Whether the nonce is accepted, and the nonce of the partition to send in the response, if
    /// any.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="partition"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">The partition is not empty and the service doesn't partition its
    /// nonces.</exception>
    /// <exception cref="Exception">The service cannot answer, and the request validator then fails closed.</exception>
    ValueTask<DPoPNonceValidationResult> ValidateNonceAsync(
        string partition,
        string? nonce,
        CancellationToken cancellationToken
    )
    {
        ThrowIfNotDefaultPartition(partition);
        return ValidateNonceAsync(nonce, cancellationToken);
    }

    /// <summary>
    /// Throws unless <paramref name="partition"/> is the empty partition, the only one a service that doesn't
    /// partition its nonces serves.
    /// </summary>
    /// <param name="partition">The partition, which comes from a closed set the host trusts, never from raw request input.</param>
    private static void ThrowIfNotDefaultPartition(string partition)
    {
        ArgumentNullException.ThrowIfNull(partition);
        if (partition.Length != 0)
            throw new NotSupportedException(
                "The DPoP nonce service doesn't partition its nonces; register one that does."
            );
    }
}
