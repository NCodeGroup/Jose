// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using Xunit.Sdk;

namespace NCode.Jose.Site.Reference;

public class AlgorithmsPageTests
{
    private static UTF8Encoding Utf8 { get; } =
        new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    #region ReplaceRegions Tests

    [Fact]
    public void ReplaceRegions_WhenGivenATable_WritesItBetweenItsComments()
    {
        const string page =
            "# Page\n\n{/* begin-generated: one */}\nold\n{/* end-generated */}\n\nEnd.\n";
        var tables = new Dictionary<string, string>
        {
            ["one"] = "| A |\n| --- |\n| `a` |",
        };

        var replaced = AlgorithmsPage.ReplaceRegions(page, tables);

        Assert.Equal(
            "# Page\n\n{/* begin-generated: one */}\n\n| A |\n| --- |\n| `a` |\n\n"
                + "{/* end-generated */}\n\nEnd.\n",
            replaced
        );
    }

    [Fact]
    public void ReplaceRegions_WhenARegionHasNoTable_FailsNamingTheRegion()
    {
        const string page =
            "{/* begin-generated: one */}\n{/* end-generated */}\n"
            + "{/* begin-generated: two */}\n{/* end-generated */}\n";
        var tables = new Dictionary<string, string> { ["one"] = "| A |" };

        var exception = Assert.Throws<TrueException>(() =>
            AlgorithmsPage.ReplaceRegions(page, tables)
        );

        Assert.Contains(
            "has a region 'two' that no table fills",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void ReplaceRegions_WhenATableHasNoRegion_FailsComparingTheNames()
    {
        const string page = "{/* begin-generated: one */}\n{/* end-generated */}\n";
        var tables = new Dictionary<string, string>
        {
            ["one"] = "| A |",
            ["two"] = "| B |",
        };

        Assert.Throws<EqualException>(() => AlgorithmsPage.ReplaceRegions(page, tables));
    }

    #endregion

    #region Page Tests

    [AllAlgorithmsFact]
    public async Task Page_WhenComparedWithTheRegisteredAlgorithms_ListsEveryOne()
    {
        var path = Path.Combine(
            AlgorithmsPage.FindRepositoryRoot(),
            AlgorithmsPage.PagePath
        );
        var text = await File.ReadAllTextAsync(path, Utf8);
        var page = text.ReplaceLineEndings("\n");
        var tables = await AlgorithmTables.CreateAsync(CancellationToken.None);

        var expected = AlgorithmsPage.ReplaceRegions(page, tables);

        if (Environment.GetEnvironmentVariable(AlgorithmsPage.UpdateVariable) == "1")
        {
            await File.WriteAllTextAsync(path, expected, Utf8);
            return;
        }

        var matches = string.Equals(expected, page, StringComparison.Ordinal);
        Assert.True(
            matches,
            $"{AlgorithmsPage.PagePath} differs from the registered algorithms: set "
                + $"{AlgorithmsPage.UpdateVariable}=1, run this test again and commit the "
                + "page it writes."
        );
    }

    #endregion
}
