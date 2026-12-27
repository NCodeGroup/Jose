// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.Providers;

/// <summary>
/// Checks an issuer and a metadata kind and builds the well-known address of the issuer's metadata document.
/// </summary>
// See ADR-1618 decisions 1 and 2.
internal static class ProviderMetadataAddress
{
    /// <summary>
    /// The text that ends an address's scheme and starts its authority.
    /// </summary>
    private const string SchemeSeparator = "://";

    /// <summary>
    /// The path segment that precedes the kind in a well-known address.
    /// </summary>
    private const string WellKnown = "/.well-known/";

    /// <summary>
    /// Checks that an issuer is an absolute <c>https</c> address without user information, a query or a fragment.
    /// </summary>
    /// <param name="issuer">The issuer as configured.</param>
    /// <returns><see langword="true"/> when the issuer is acceptable.</returns>
    public static bool IsIssuer([NotNullWhen(true)] string? issuer) =>
        IsIssuer(issuer, allowLoopbackHttp: false);

    /// <summary>
    /// Checks that an issuer is an absolute <c>https</c> address without user information, a query or a fragment,
    /// or, when <paramref name="allowLoopbackHttp"/> is set, such an <c>http</c> address on a loopback host.
    /// </summary>
    /// <param name="issuer">The issuer as configured.</param>
    /// <param name="allowLoopbackHttp">
    /// <see langword="true"/> to accept an <c>http</c> issuer on a loopback host.
    /// </param>
    /// <returns><see langword="true"/> when the issuer is acceptable.</returns>
    // See ADR-1728 decision 2.
    public static bool IsIssuer([NotNullWhen(true)] string? issuer, bool allowLoopbackHttp)
    {
        return DiscoveryAddress.TryParse(issuer, allowLoopbackHttp, out _) && !issuer.Contains('?');
    }

    /// <summary>
    /// Checks that a kind is one path segment of ASCII letters, digits, <c>-</c>, <c>.</c> and <c>_</c> other than
    /// <c>.</c> and <c>..</c>, so it can't add a path, a query or an authority to an address.
    /// </summary>
    /// <param name="kind">The kind as configured.</param>
    /// <returns><see langword="true"/> when the kind is acceptable.</returns>
    public static bool IsKind([NotNullWhen(true)] string? kind)
    {
        if (string.IsNullOrEmpty(kind) || kind is "." or "..")
        {
            return false;
        }

        foreach (var character in kind)
        {
            if (!char.IsAsciiLetterOrDigit(character) && character is not ('-' or '.' or '_'))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Builds the address of the metadata document of an issuer. The <c>openid-configuration</c> kind is appended to
    /// the issuer; any other kind is inserted between the issuer's authority and its path.
    /// </summary>
    /// <param name="issuer">The issuer, which <see cref="IsIssuer(string, bool)"/> accepts.</param>
    /// <param name="kind">The kind, which <see cref="IsKind"/> accepts.</param>
    /// <returns>The address of the metadata document.</returns>
    public static string Build(string issuer, string kind)
    {
        var trimmed = issuer.EndsWith('/') ? issuer[..^1] : issuer;

        if (
            string.Equals(kind, ProviderMetadataKinds.OpenIdConfiguration, StringComparison.Ordinal)
        )
        {
            return trimmed + WellKnown + kind;
        }

        var authorityStart =
            trimmed.IndexOf(SchemeSeparator, StringComparison.Ordinal) + SchemeSeparator.Length;
        var pathStart = trimmed.IndexOf('/', authorityStart);
        var authority = pathStart < 0 ? trimmed : trimmed[..pathStart];
        var path = pathStart < 0 ? string.Empty : trimmed[pathStart..];

        return authority + WellKnown + kind + path;
    }
}
