// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Buffers;

namespace NCode.Jose.Site.Reference;

public class ApiReferenceProjectsTests
{
    #region Projects Tests

    [Fact]
    public void Projects_WhenComparedWithSrc_ListEveryProject()
    {
        var root = RepositoryRoot.Find();

        var config = JsonElement.Parse(
            File.ReadAllText(
                Path.Combine(root, "docs", "site", "site.config.json"),
                SecureEncoding.UTF8
            )
        );
        var listed = config
            .GetProperty("apiReference")
            .GetProperty("projects")
            .EnumerateArray()
            .Select(element => element.GetString())
            .Order(StringComparer.Ordinal)
            .ToArray();

        var expected = Directory
            .GetDirectories(Path.Combine(root, "src"))
            .Select(directory => Path.GetFileName(directory))
            .Select(name => $"src/{name}/{name}.csproj")
            .Order(StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(expected, listed);
    }

    #endregion
}
