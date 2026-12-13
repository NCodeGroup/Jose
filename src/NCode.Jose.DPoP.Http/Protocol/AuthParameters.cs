// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Text;

namespace NCode.Jose.DPoP.Http.Protocol;

// RFC 9110 §5.6.2 and §11.2; see ADR-1633 decision 6.
/// <summary>
/// Provides the read of the parameters of an authentication challenge.
/// </summary>
internal static class AuthParameters
{
    /// <summary>
    /// Gets the characters that a token may hold.
    /// </summary>
    private static SearchValues<char> TokenCharacters { get; } =
        SearchValues.Create(
            "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        );

    /// <summary>
    /// Determines whether the parameters of a challenge hold a parameter with a given name and value. Parameters that
    /// are not well formed hold none.
    /// </summary>
    /// <param name="parameters">The parameters of the challenge.</param>
    /// <param name="name">The name to look for, compared without regard to case.</param>
    /// <param name="value">The value to look for, compared as it is.</param>
    /// <returns><see langword="true"/> when the parameters are well formed and hold the parameter.</returns>
    public static bool HasValue(string? parameters, string name, string value)
    {
        var found = false;
        var rest = parameters.AsSpan();
        while (true)
        {
            rest = rest.TrimStart(" \t,");
            if (rest.IsEmpty)
            {
                return found;
            }

            if (!TryReadParameter(ref rest, out var parameterName, out var parameterValue))
            {
                return false;
            }

            if (
                parameterName.Equals(name, StringComparison.OrdinalIgnoreCase)
                && parameterValue == value
            )
            {
                found = true;
            }

            rest = rest.TrimStart(" \t");
            if (!rest.IsEmpty && rest[0] != ',')
            {
                return false;
            }
        }
    }

    /// <summary>
    /// Reads one parameter from the start of the text and moves the text past it.
    /// </summary>
    /// <param name="rest">The text to read from.</param>
    /// <param name="name">The name of the parameter.</param>
    /// <param name="value">The value of the parameter, unquoted.</param>
    /// <returns><see langword="true"/> when the text starts with a well formed parameter.</returns>
    private static bool TryReadParameter(
        ref ReadOnlySpan<char> rest,
        out ReadOnlySpan<char> name,
        out string value
    )
    {
        name = default;
        value = string.Empty;

        var nameLength = rest.IndexOfAnyExcept(TokenCharacters);
        if (nameLength <= 0)
        {
            return false;
        }

        name = rest[..nameLength];
        rest = rest[nameLength..].TrimStart(" \t");
        if (rest.IsEmpty || rest[0] != '=')
        {
            return false;
        }

        rest = rest[1..].TrimStart(" \t");
        if (!rest.IsEmpty && rest[0] == '"')
        {
            return TryReadQuotedString(ref rest, out value);
        }

        var valueLength = rest.IndexOfAnyExcept(TokenCharacters);
        if (valueLength == -1)
        {
            valueLength = rest.Length;
        }

        if (valueLength == 0)
        {
            return false;
        }

        value = rest[..valueLength].ToString();
        rest = rest[valueLength..];
        return true;
    }

    /// <summary>
    /// Reads a quoted string from the start of the text and moves the text past its closing quote.
    /// </summary>
    /// <param name="rest">The text to read from, which starts with the opening quote.</param>
    /// <param name="value">The characters of the string, without the quotes and the escapes.</param>
    /// <returns><see langword="true"/> when the string is closed.</returns>
    private static bool TryReadQuotedString(ref ReadOnlySpan<char> rest, out string value)
    {
        value = string.Empty;

        var builder = new StringBuilder();
        var index = 1;
        while (index < rest.Length)
        {
            var current = rest[index];
            if (current == '"')
            {
                value = builder.ToString();
                rest = rest[(index + 1)..];
                return true;
            }

            if (current == '\\')
            {
                index++;
                if (index >= rest.Length)
                {
                    return false;
                }

                current = rest[index];
            }

            builder.Append(current);
            index++;
        }

        return false;
    }
}
