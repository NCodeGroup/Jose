// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Cwt.Validation;
using NCode.Jose.StatusLists;

namespace NCode.Cwt.StatusLists;

/// <summary>
/// Issues and reads CWT status list tokens (draft-ietf-oauth-status-list-21 §5.2) over <see cref="Issuance.ICwtIssuer"/>
/// and <see cref="ICwtValidator"/>. A read counts a list only when its token verifies and its <c>sub</c> equals the
/// URI the referencing token names, within a size limit.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1648 decision 4, ADR-1650 and ADR-1651.
[PublicAPI]
[Experimental("NCJEXP0002")]
public interface ICwtStatusListTokenService
{
    /// <summary>
    /// Issues a CWT status list token: a <c>COSE_Sign1</c> message of type <c>application/statuslist+cwt</c> whose
    /// claims are <c>iss</c>, <c>sub</c> (the URI), <c>iat</c>, <c>exp</c>, <c>ttl</c> when set and the
    /// <c>status_list</c> map of <c>bits</c> and <c>lst</c>. The list is compressed here.
    /// </summary>
    /// <param name="parameters">The claims and the protection of the token.</param>
    /// <param name="cancellationToken">A token that cancels the signing.</param>
    /// <returns>The encoded token.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A parameter is invalid, such as an empty issuer or URI, an expiration time
    /// that is not after the issue time, or a time to live that is not a positive whole number of seconds.
    /// </exception>
    ValueTask<byte[]> IssueAsync(
        CwtStatusListTokenParameters parameters,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Validates a CWT status list token under <paramref name="parameters"/>, whose <c>TokenType</c> must be
    /// <c>application/statuslist+cwt</c>, compares its <c>sub</c> claim with <paramref name="uri"/> ordinally, with no
    /// normalization, and only then decompresses its list within <paramref name="maxDecompressedSizeBytes"/>. A token
    /// without <c>iat</c> fails with <see cref="CwtValidationFailureCodes.InvalidLifetime"/>, and one without
    /// <c>status_list</c> with <see cref="CwtValidationFailureCodes.MissingClaim"/>.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="uri">The URI the referencing token names: the token's <c>sub</c> claim must equal it.</param>
    /// <param name="parameters">What the validator accepts, with <c>TokenType</c> set to
    /// <c>application/statuslist+cwt</c>.</param>
    /// <param name="maxDecompressedSizeBytes">The most bytes the list may hold after decompression; at least 1.</param>
    /// <param name="cancellationToken">A token that cancels the read.</param>
    /// <returns>The status list token that was read.</returns>
    /// <remarks>The method reads <paramref name="token"/> only until the returned task completes and keeps no
    /// reference to it, so a caller may return a pooled buffer then.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="uri"/> or <paramref name="parameters"/> is
    /// <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxDecompressedSizeBytes"/> is less than 1.
    /// </exception>
    /// <exception cref="ArgumentException"><paramref name="token"/> is empty, <paramref name="uri"/> is empty, or the
    /// <c>TokenType</c> of <paramref name="parameters"/> is not <c>application/statuslist+cwt</c>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> is canceled.</exception>
    /// <exception cref="StatusListException">The token could not be read; its
    /// <see cref="StatusListException.FailureCode"/> is the failure code of its validation, which
    /// <see cref="CwtValidationFailureCodes"/> and the COSE codes name,
    /// <see cref="CwtValidationFailureCodes.InvalidSubject"/> when its <c>sub</c> is not <paramref name="uri"/>, or
    /// <see cref="CwtValidationFailureCodes.InvalidStatusList"/> or
    /// <see cref="CwtValidationFailureCodes.StatusListTooLarge"/> when its list cannot be read.</exception>
    ValueTask<StatusListToken> ReadAsync(
        ReadOnlyMemory<byte> token,
        string uri,
        CwtValidationParameters parameters,
        int maxDecompressedSizeBytes,
        CancellationToken cancellationToken
    );
}
