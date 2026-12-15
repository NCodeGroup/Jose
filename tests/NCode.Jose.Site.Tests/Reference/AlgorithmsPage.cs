// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// The algorithms page, docs/site/reference/algorithms.mdx, whose tables
/// <see cref="AlgorithmTables"/> writes between a <c>{/* begin-generated: &lt;name&gt; */}</c>
/// comment and the <c>{/* end-generated */}</c> comment after it (ADR-1690).
/// </summary>
internal static class AlgorithmsPage
{
    /// <summary>
    /// The page's path from the repository root.
    /// </summary>
    public const string PagePath = "docs/site/reference/algorithms.mdx";

    /// <summary>
    /// The environment variable that, set to 1, has the test write the page.
    /// </summary>
    public const string UpdateVariable = "NCODE_JOSE_UPDATE_ALGORITHMS";

    private const string BeginPrefix = "{/* begin-generated: ";
    private const string BeginSuffix = " */}";
    private const string EndMarker = "{/* end-generated */}";

    /// <summary>
    /// Replaces the text of each region of a page with its table, a blank line before and
    /// after it.
    /// </summary>
    /// <param name="page">The page's text, with line feeds.</param>
    /// <param name="tables">Each table, by the name of its region.</param>
    /// <returns>The page with its tables.</returns>
    public static string ReplaceRegions(
        string page,
        IReadOnlyDictionary<string, string> tables
    )
    {
        var builder = new StringBuilder();
        var names = new List<string>();
        var position = 0;
        int begin;
        while (
            (begin = page.IndexOf(BeginPrefix, position, StringComparison.Ordinal)) >= 0
        )
        {
            var nameStart = begin + BeginPrefix.Length;
            var nameEnd = page.IndexOf(BeginSuffix, nameStart, StringComparison.Ordinal);
            Assert.True(nameEnd >= 0, $"A region of {PagePath} has no end to its name.");
            var name = page[nameStart..nameEnd];
            var contentStart = nameEnd + BeginSuffix.Length;
            var end = page.IndexOf(EndMarker, contentStart, StringComparison.Ordinal);
            Assert.True(
                end >= 0,
                $"The region '{name}' of {PagePath} has no {EndMarker}."
            );
            var known = tables.TryGetValue(name, out var table);
            Assert.True(known, $"{PagePath} has a region '{name}' that no table fills.");
            builder.Append(page, position, contentStart - position);
            builder.Append("\n\n").Append(table).Append("\n\n");
            names.Add(name);
            position = end;
        }

        builder.Append(page, position, page.Length - position);
        Assert.Equal(
            tables.Keys.Order(StringComparer.Ordinal),
            names.Order(StringComparer.Ordinal)
        );
        return builder.ToString();
    }

    /// <summary>
    /// Finds the repository root, the folder above the test's output that holds
    /// NCode.Jose.slnx, since the test reads and writes the committed page there.
    /// </summary>
    /// <returns>The repository root.</returns>
    public static string FindRepositoryRoot()
    {
        for (
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            var solution = Path.Combine(directory.FullName, "NCode.Jose.slnx");
            if (File.Exists(solution))
                return directory.FullName;
        }

        throw new InvalidOperationException(
            "No folder above the test holds NCode.Jose.slnx."
        );
    }
}
