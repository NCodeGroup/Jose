// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using Microsoft.Extensions.Primitives;

namespace NCode.Jwt.AspNetCore.Authentication;

// RFC 6750 §2.1, RFC 9110 §11.1 and §11.4, and RFC 9449 §7.1; see ADR-1622 decision 5, ADR-1640 decision 3 and ADR-1660.
/// <summary>
/// Reads the bearer token of the <c>Authorization</c> header values of a request.
/// </summary>
internal static class BearerTokenReader
{
    /// <summary>
    /// The name of the authentication scheme in the <c>Authorization</c> header and in the <c>WWW-Authenticate</c>
    /// header of a challenge.
    /// </summary>
    public const string Scheme = "Bearer";

    /// <summary>
    /// The characters of the <c>b64token</c> syntax, without its trailing <c>=</c> characters.
    /// </summary>
    private static SearchValues<char> TokenCharacters { get; } =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/");

    /// <summary>
    /// Reads the bearer token of the <c>Authorization</c> header values of a request.
    /// </summary>
    /// <param name="authorization">The <c>Authorization</c> header values of the request.</param>
    /// <param name="token">The token when the result is <see cref="BearerTokenStatus.Found"/>, otherwise empty.</param>
    /// <returns>What the header holds for the <c>Bearer</c> scheme.</returns>
    public static BearerTokenStatus Read(StringValues authorization, out string token) =>
        Read(authorization, Scheme, out token);

    /// <summary>
    /// Reads the token of an authentication scheme whose credentials have the <c>b64token</c> syntax, which the
    /// <c>token68</c> syntax of the <c>DPoP</c> scheme shares, from the <c>Authorization</c> header values of a
    /// request.
    /// </summary>
    /// <param name="authorization">The <c>Authorization</c> header values of the request.</param>
    /// <param name="scheme">The name of the authentication scheme to read.</param>
    /// <param name="token">The token when the result is <see cref="BearerTokenStatus.Found"/>, otherwise empty.</param>
    /// <returns>What the header holds for the scheme.</returns>
    public static BearerTokenStatus Read(
        StringValues authorization,
        string scheme,
        out string token
    )
    {
        token = string.Empty;

        if (authorization.Count == 0)
            return BearerTokenStatus.None;

        if (authorization.Count > 1)
            return BearerTokenStatus.Malformed;

        var value = (authorization[0] ?? string.Empty).AsSpan();

        // A header that is present and blank is malformed, never read as if it had not been sent.
        if (value.IsWhiteSpace())
            return BearerTokenStatus.Malformed;

        if (!value.StartsWith(scheme, StringComparison.OrdinalIgnoreCase))
            return BearerTokenStatus.None;

        var rest = value[scheme.Length..];
        if (!rest.IsEmpty && rest[0] != ' ')
            return BearerTokenStatus.None;

        var credentials = rest.TrimStart(' ');
        if (!IsToken(credentials))
            return BearerTokenStatus.Malformed;

        token = credentials.ToString();
        return BearerTokenStatus.Found;
    }

    /// <summary>
    /// Determines whether a value has the <c>b64token</c> syntax.
    /// </summary>
    /// <param name="value">The value to check.</param>
    /// <returns><see langword="true"/> when the value has the <c>b64token</c> syntax.</returns>
    private static bool IsToken(ReadOnlySpan<char> value)
    {
        var body = value.TrimEnd('=');
        return body.Length > 0 && !body.ContainsAnyExcept(TokenCharacters);
    }
}
