// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jose.StatusLists;

namespace NCode.Jwt.SdJwt.Verification;

/// <summary>
/// Resolves a credential's status from the <c>status_list</c> reference of its <c>status</c> claim
/// (draft-ietf-oauth-status-list-21 §6.2) for the <see cref="SdJwtStatusCheck"/> of an SD-JWT verification. A
/// resolver answers the status or throws: a <see cref="StatusListException"/> when it read a list and refused it,
/// and any other exception when it could not get the list, which the verifier reads as an outage.
/// </summary>
/// <seealso href="/guides/sd-jwt/"/>
// See ADR-1732 decision 2.
[PublicAPI]
[Experimental("NCJEXP0002")]
public interface ISdJwtStatusResolver
{
    /// <summary>
    /// Gets the status at <paramref name="reference"/>.
    /// </summary>
    /// <param name="reference">The <c>status_list</c> reference of the credential's issuer-signed payload.</param>
    /// <param name="cancellationToken">A token that cancels the resolution.</param>
    /// <returns>The status at the reference's index, such as <see cref="TokenStatuses.Valid"/>.</returns>
    /// <exception cref="StatusListException">The list was read and refused, or the index is past its end; its
    /// <see cref="StatusListException.FailureCode"/> names why.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> is canceled.</exception>
    ValueTask<byte> ResolveStatusAsync(
        StatusListReference reference,
        CancellationToken cancellationToken
    );
}
