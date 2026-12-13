// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Checks the address of a document as written and redacts it for messages.
/// </summary>
internal static class DiscoveryAddress
{
    /// <summary>
    /// The scheme prefix every accepted address starts with.
    /// </summary>
    private const string HttpsPrefix = "https://";

    /// <summary>
    /// Gets the characters an address must not hold: a fragment marker, a backslash and whitespace.
    /// </summary>
    private static SearchValues<char> Forbidden { get; } = SearchValues.Create("#\\ \t\r\n");

    /// <summary>
    /// Gets the characters that end an address's authority.
    /// </summary>
    private static SearchValues<char> AuthorityEnd { get; } = SearchValues.Create("/?");

    /// <summary>
    /// Parses an address as written, accepting only an absolute <c>https</c> address without user information or a
    /// fragment.
    /// </summary>
    /// <param name="value">The address as written.</param>
    /// <param name="address">The parsed address, when this method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the address is acceptable.</returns>
    public static bool TryParse(
        [NotNullWhen(true)] string? value,
        [NotNullWhen(true)] out Uri? address
    )
    {
        address = null;

        if (value is null || !value.StartsWith(HttpsPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var text = value.AsSpan();
        if (text.ContainsAny(Forbidden))
        {
            return false;
        }

        var rest = text[HttpsPrefix.Length..];
        var end = rest.IndexOfAny(AuthorityEnd);
        var authority = end < 0 ? rest : rest[..end];
        if (authority.IsEmpty || authority.Contains('@'))
        {
            return false;
        }

        return Uri.TryCreate(value, UriKind.Absolute, out address);
    }

    /// <summary>
    /// Writes an address for a message: its scheme, host, port and path, without its query.
    /// </summary>
    /// <param name="address">The address to redact.</param>
    /// <returns>The address without its query.</returns>
    public static string Redact(Uri address)
    {
        return address.GetComponents(
            UriComponents.SchemeAndServer | UriComponents.Path,
            UriFormat.UriEscaped
        );
    }
}
