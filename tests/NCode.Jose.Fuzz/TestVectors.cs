// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.RegularExpressions;
using NCode.Buffers;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Reads the string constants of a test source file that the project embeds, such as the published examples the COSE
/// tests run against, so the seeds are the tests' own data.
/// </summary>
// See ADR-1692 decision 4.
internal static partial class TestVectors
{
    /// <summary>
    /// Reads the string constants of an embedded test source file.
    /// </summary>
    /// <param name="resourceName">The logical name of the embedded file.</param>
    /// <param name="cancellationToken">A token that cancels the read.</param>
    /// <returns>The values of the file's <c>public const string</c> declarations, by name.</returns>
    /// <exception cref="InvalidOperationException">The file is not embedded, or holds no constant.</exception>
    public static async ValueTask<IReadOnlyDictionary<string, string>> ReadAsync(
        string resourceName,
        CancellationToken cancellationToken
    )
    {
        await using var stream = typeof(TestVectors).Assembly.GetManifestResourceStream(
            resourceName
        ) ?? throw new InvalidOperationException($"No embedded test file {resourceName}.");
        using var reader = new StreamReader(stream, SecureEncoding.UTF8);
        var source = await reader.ReadToEndAsync(cancellationToken);

        var constants = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var match in ConstantPattern().Matches(source).Cast<Match>())
            constants[match.Groups["name"].Value] = match.Groups["value"].Value;

        return constants.Count == 0
            ? throw new InvalidOperationException($"No constant in {resourceName}.")
            : constants;
    }

    /// <summary>
    /// Decodes upper-case hexadecimal text.
    /// </summary>
    /// <param name="hex">The hexadecimal text.</param>
    /// <returns>The bytes the text encodes.</returns>
    public static byte[] DecodeHex(string hex) =>
        BinaryTextEncoding.DecodeToArray(hex, BinaryTextFormat.HexUpper);

    /// <summary>
    /// Matches a <c>public const string</c> declaration and its value, on one line or two.
    /// </summary>
    /// <returns>The pattern, whose <c>name</c> and <c>value</c> groups hold the constant's name and value.</returns>
    [GeneratedRegex("""public const string (?<name>\w+) =\s*"(?<value>[^"]*)";""")]
    private static partial Regex ConstantPattern();
}
