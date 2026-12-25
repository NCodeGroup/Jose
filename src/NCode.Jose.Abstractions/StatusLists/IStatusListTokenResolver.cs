// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.StatusLists;

/// <summary>
/// Defines the contract of a resolver that fetches a status list token by the URI a token's status reference names.
/// The caller supplies it, such as the HTTP resolver that <c>AddStatusListTokenResolver()</c> of
/// <c>NCode.Jose.Discovery</c> registers.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1651 decisions 1 and 2, and ADR-1676.
[PublicAPI]
[Experimental("NCJEXP0002")]
public interface IStatusListTokenResolver
{
    /// <summary>
    /// Resolves the status list token at a URI.
    /// </summary>
    /// <param name="uri">The URI of the status list token: the <c>uri</c> member of a token's status reference.</param>
    /// <param name="mediaType">The media type to ask for: <see cref="StatusListToken.JwtMediaType"/> or
    /// <see cref="StatusListToken.CwtMediaType"/>.</param>
    /// <param name="cancellationToken">A token that cancels the resolution.</param>
    /// <returns>The bytes of the token as received, the compact serialization of a JWT or the binary CWT. It is never
    /// empty and never a substitute token: a resolver that cannot answer the token throws.</returns>
    /// <remarks>A validation that checks a token's status treats any exception this method throws, other than an
    /// <see cref="OperationCanceledException"/> for the caller's cancellation, as an outage: the token fails with
    /// <c>status_list_unavailable</c>, and the exception is the failure's inner exception.</remarks>
    ValueTask<ReadOnlyMemory<byte>> ResolveAsync(
        string uri,
        string mediaType,
        CancellationToken cancellationToken
    );
}
