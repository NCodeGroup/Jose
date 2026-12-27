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
    /// The scheme prefix of an <c>https</c> address.
    /// </summary>
    private const string HttpsPrefix = "https://";

    /// <summary>
    /// The scheme prefix of an <c>http</c> address, accepted only on a loopback host for a source that allows it.
    /// </summary>
    private const string HttpPrefix = "http://";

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
    ) => TryParse(value, allowLoopbackHttp: false, out address);

    /// <summary>
    /// Parses an address as written, accepting an absolute <c>https</c> address without user information or a
    /// fragment and, when <paramref name="allowLoopbackHttp"/> is set, such an <c>http</c> address whose host is a
    /// loopback host: <c>localhost</c>, a <c>127.0.0.0/8</c> address or <c>[::1]</c>.
    /// </summary>
    /// <param name="value">The address as written.</param>
    /// <param name="allowLoopbackHttp">
    /// <see langword="true"/> to accept an <c>http</c> address on a loopback host.
    /// </param>
    /// <param name="address">The parsed address, when this method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the address is acceptable.</returns>
    // See ADR-1728 decision 2.
    public static bool TryParse(
        [NotNullWhen(true)] string? value,
        bool allowLoopbackHttp,
        [NotNullWhen(true)] out Uri? address
    )
    {
        address = null;

        if (value is null)
        {
            return false;
        }

        var isHttps = value.StartsWith(HttpsPrefix, StringComparison.OrdinalIgnoreCase);
        var isHttp =
            !isHttps
            && allowLoopbackHttp
            && value.StartsWith(HttpPrefix, StringComparison.OrdinalIgnoreCase);
        if (!isHttps && !isHttp)
        {
            return false;
        }

        var text = value.AsSpan();
        if (text.ContainsAny(Forbidden))
        {
            return false;
        }

        var prefixLength = isHttps ? HttpsPrefix.Length : HttpPrefix.Length;
        var rest = text[prefixLength..];
        var end = rest.IndexOfAny(AuthorityEnd);
        var authority = end < 0 ? rest : rest[..end];
        if (authority.IsEmpty || authority.Contains('@'))
        {
            return false;
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out var parsed))
        {
            return false;
        }

        // An http address names a loopback host as written, and the connect callback connects it only to a loopback
        // address, so a name that resolves elsewhere is refused there (ADR-1728 decision 4).
        if (isHttp && !parsed.IsLoopback)
        {
            return false;
        }

        address = parsed;
        return true;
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
