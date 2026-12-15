// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// Writes a Markdown table of the algorithms page (ADR-1690).
/// </summary>
internal static class MarkdownTable
{
    /// <summary>
    /// Writes a Markdown table: its head row, its delimiter row and its body rows.
    /// </summary>
    /// <param name="headings">The head cells.</param>
    /// <param name="rows">The body rows, one array of cells each.</param>
    /// <returns>The table's lines, joined by line feeds, without a final one.</returns>
    public static string Write(string[] headings, IEnumerable<string[]> rows)
    {
        var builder = new StringBuilder();
        string[] delimiters = [.. headings.Select(_ => "---")];
        string[][] lines = [headings, delimiters, .. rows];
        foreach (var cells in lines)
            builder.Append("| ").AppendJoin(" | ", cells).Append(" |\n");
        return builder.ToString().TrimEnd('\n');
    }
}
