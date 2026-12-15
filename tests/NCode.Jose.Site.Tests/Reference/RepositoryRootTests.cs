// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

public class RepositoryRootTests
{
    #region Find Tests

    [Fact]
    public void Find_WhenCalledFromTheTestOutput_ReturnsTheFolderOfTheSolution()
    {
        var root = RepositoryRoot.Find();

        Assert.True(File.Exists(Path.Combine(root, "NCode.Jose.slnx")));
    }

    #endregion
}
