// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jose.StatusLists;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Reads a JWT status list token (draft-ietf-oauth-status-list-21 §5.1): it counts only when it verifies and its
/// <c>sub</c> equals the URI the referencing token names.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1650 and ADR-1651 decision 3.
[PublicAPI]
[Experimental("NCJEXP0002")]
public interface IJwtStatusListTokenReader
{
    /// <summary>
    /// Validates a status list token under <paramref name="parameters"/>, which must have the status list token
    /// profile applied (<c>ValidateStatusListToken</c>), compares its <c>sub</c> claim with <paramref name="uri"/>
    /// ordinally, with no normalization, and only then decompresses its list within
    /// <paramref name="maxDecompressedSizeBytes"/>.
    /// </summary>
    /// <param name="token">The compact serialization of the status list token.</param>
    /// <param name="uri">The URI the referencing token names: the token's <c>sub</c> claim must equal it.</param>
    /// <param name="parameters">The validation parameters of the status list token, which hold its keys, signature
    /// algorithms and issuers, with the status list token profile applied.</param>
    /// <param name="maxDecompressedSizeBytes">The most bytes the list may hold after decompression; at least 1.
    /// <see cref="TokenStatusList.DefaultMaxDecompressedSizeBytes"/> is the default of the status list contracts.</param>
    /// <param name="cancellationToken">A token that cancels the read.</param>
    /// <returns>The status list token that was read.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="token"/>, <paramref name="uri"/> or
    /// <paramref name="parameters"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxDecompressedSizeBytes"/> is less than 1.
    /// </exception>
    /// <exception cref="ArgumentException"><paramref name="uri"/> is empty, or <paramref name="parameters"/> has no
    /// <see cref="StatusListTokenRequirement"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> is canceled.</exception>
    /// <exception cref="StatusListException">The token could not be read; its
    /// <see cref="StatusListException.FailureCode"/> is the failure code of its validation (the validation's
    /// exception is the inner one), <see cref="JwtValidationFailureCodes.InvalidSubject"/> when its <c>sub</c> is not
    /// <paramref name="uri"/>, or <see cref="StatusListFailureCodes.InvalidStatusList"/> or
    /// <see cref="StatusListFailureCodes.StatusListTooLarge"/> when its list cannot be read.</exception>
    // See ADR-1651 decision 3.
    ValueTask<StatusListToken> ReadAsync(
        string token,
        string uri,
        JwtValidationParameters parameters,
        int maxDecompressedSizeBytes,
        CancellationToken cancellationToken
    );
}
