// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

/// <summary>
/// The repository root, the folder above the tests' output that holds NCode.Jose.slnx.
/// The reference tests read the committed files of the source tree there, and in update
/// mode write them there: copies in the output folder would be neither checked nor
/// updated.
/// </summary>
internal static class RepositoryRoot
{
    /// <summary>
    /// Finds the repository root, walking up from the tests' output folder to the first
    /// folder that holds NCode.Jose.slnx.
    /// </summary>
    /// <returns>The repository root.</returns>
    public static string Find()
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
