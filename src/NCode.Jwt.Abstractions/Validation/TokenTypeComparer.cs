// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;

namespace NCode.Jwt.Validation;

/// <summary>
/// Compares <c>typ</c> JOSE header values as media types, by the rules of <c>RFC 7515</c> §4.1.9 that
/// <see cref="JoseTokenTypes.AreSame"/> applies: the <c>application/</c> prefix is optional and case is ignored.
/// </summary>
internal sealed class TokenTypeComparer : IEqualityComparer<string>
{
    /// <summary>
    /// Gets the shared instance of the comparer.
    /// </summary>
    public static TokenTypeComparer Instance { get; } = new();

    /// <summary>
    /// Determines whether two <c>typ</c> values denote the same media type.
    /// </summary>
    /// <param name="x">The first <c>typ</c> value, or <see langword="null"/>.</param>
    /// <param name="y">The second <c>typ</c> value, or <see langword="null"/>.</param>
    /// <returns><see langword="true"/> when both are <see langword="null"/> or both denote the same media type;
    /// otherwise, <see langword="false"/>.</returns>
    public bool Equals(string? x, string? y) =>
        ReferenceEquals(x, y) || JoseTokenTypes.AreSame(x, y);

    /// <summary>
    /// Returns a hash code for a <c>typ</c> value that is the same for every value that denotes the same media type.
    /// </summary>
    /// <param name="obj">The <c>typ</c> value, which is neither <see langword="null"/> nor empty.</param>
    /// <returns>The hash code of the value's normalized media type, ignoring case.</returns>
    public int GetHashCode(string obj)
    {
        var normalized = JoseTokenTypes.Normalize(obj);
        return StringComparer.OrdinalIgnoreCase.GetHashCode(normalized);
    }
}
