// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose;

/// <summary>
/// Copies the dictionaries of header members that the signature, encryption and recipient parameters take, so each
/// keeps one rule for its copy.
/// </summary>
// See ADR-1686 decision 2.
internal static class HeaderDictionaries
{
    /// <summary>
    /// Copies a dictionary of header members into a read-only dictionary that keeps the caller's order and compares
    /// its names ordinally.
    /// </summary>
    /// <param name="members">The header members to copy, or <see langword="null"/> for none.</param>
    /// <returns>The copy, or <see langword="null"/> when <paramref name="members"/> is
    /// <see langword="null"/>.</returns>
    public static IReadOnlyDictionary<string, object>? CopyInOrder(
        IReadOnlyDictionary<string, object>? members
    ) =>
        members is null
            ? null
            : new Dictionary<string, object>(members, StringComparer.Ordinal).AsReadOnly();
}
