// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.Issuance;

/// <summary>
/// Copies the dictionaries of extra claims and header parameters that the issuance parameters and the token profile
/// builders take, so each keeps one rule for its copy.
/// </summary>
// See ADR-1686 decision 2.
internal static class ClaimDictionaries
{
    /// <summary>
    /// Copies a dictionary of claims into a read-only dictionary that keeps the caller's order and compares its names
    /// ordinally.
    /// </summary>
    /// <param name="claims">The claims to copy, or <see langword="null"/> for none.</param>
    /// <returns>The copy, or <see langword="null"/> when <paramref name="claims"/> is <see langword="null"/>.</returns>
    public static IReadOnlyDictionary<string, object>? CopyInOrder(
        IReadOnlyDictionary<string, object>? claims
    ) =>
        claims is null
            ? null
            : new Dictionary<string, object>(claims, StringComparer.Ordinal).AsReadOnly();
}
