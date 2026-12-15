// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.RegularExpressions;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// How the algorithms page cites the specification that defines an algorithm, and the
/// specification of each SD-JWT hash algorithm (ADR-1691). A citation is
/// <c>RFC &lt;number&gt; §&lt;section&gt;</c> or the W3C Web Cryptography API; several
/// are separated by a comma and a space.
/// </summary>
internal static partial class AlgorithmSpecifications
{
    /// <summary>
    /// The citation of the W3C Web Cryptography API.
    /// </summary>
    public const string WebCrypto = "W3C Web Cryptography API";

    /// <summary>
    /// Gets the specification of each SD-JWT hash algorithm, by its <c>_sd_alg</c> name.
    /// </summary>
    public static Dictionary<string, string> SdJwt { get; } =
        new(StringComparer.Ordinal)
        {
            ["sha-256"] = "RFC 9901 §4.1.1",
            ["sha-384"] = "RFC 9901 §4.1.1",
            ["sha-512"] = "RFC 9901 §4.1.1",
        };

    /// <summary>
    /// Writes the links to the specification of an algorithm, failing when it has none.
    /// </summary>
    /// <typeparam name="TKey">The type of the algorithm's identifier.</typeparam>
    /// <param name="specifications">The specifications, by identifier.</param>
    /// <param name="key">The algorithm's identifier.</param>
    /// <returns>The links, separated by <c>", "</c>.</returns>
    public static string LinkOf<TKey>(Dictionary<TKey, string> specifications, TKey key)
        where TKey : notnull
    {
        var found = specifications.TryGetValue(key, out var specification);
        Assert.True(found, $"The algorithm {key} has no specification: add it.");
        return ToLinks(specification ?? string.Empty);
    }

    /// <summary>
    /// Writes each citation of a specification as a Markdown link to it.
    /// </summary>
    /// <param name="specification">One citation, or several separated by
    /// <c>", "</c>.</param>
    /// <returns>The links, separated by <c>", "</c>.</returns>
    public static string ToLinks(string specification)
    {
        var links = specification.Split(", ").Select(ToLink);
        return string.Join(", ", links);
    }

    /// <summary>
    /// Writes one citation as a Markdown link to the RFC section, on the RFC Editor's
    /// site, or to the W3C Web Cryptography API.
    /// </summary>
    /// <param name="citation">The citation.</param>
    /// <returns>The link.</returns>
    private static string ToLink(string citation)
    {
        if (citation == WebCrypto)
            return $"[{citation}](https://www.w3.org/TR/WebCryptoAPI/)";

        var match = RfcPattern().Match(citation);
        Assert.True(
            match.Success,
            $"'{citation}' is neither an RFC section nor {WebCrypto}."
        );
        var number = match.Groups["number"].Value;
        var section = match.Groups["section"].Value;
        return $"[{citation}](https://www.rfc-editor.org/rfc/rfc{number}#section-{section})";
    }

    /// <summary>
    /// Matches a citation of an RFC section, such as <c>RFC 7518 §3.2</c>.
    /// </summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"^RFC (?<number>\d+) §(?<section>\d+(\.\d+)*)$")]
    private static partial Regex RfcPattern();
}
