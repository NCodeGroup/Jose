// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

public class MarkdownTableTests
{
    #region Write Tests

    [Fact]
    public void Write_WhenGivenHeadingsAndRows_WritesATable()
    {
        string[][] rows =
        [
            ["`a`", "One"],
            ["`b`", "Two"],
        ];

        var table = MarkdownTable.Write(["Name", "Text"], rows);

        Assert.Equal(
            "| Name | Text |\n| --- | --- |\n| `a` | One |\n| `b` | Two |",
            table
        );
    }

    #endregion
}
