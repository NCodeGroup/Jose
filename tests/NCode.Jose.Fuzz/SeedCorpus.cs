// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Fuzz;

/// <summary>
/// Writes the seed corpus: a folder per target, of inputs this run encodes with the packages and the published examples
/// the tests hold.
/// </summary>
// See ADR-1692 decision 4: no seed file is committed.
internal static class SeedCorpus
{
    /// <summary>
    /// Writes the seed corpus into a folder, one subfolder per target.
    /// </summary>
    /// <param name="folder">The folder that receives the seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that completes when every target's seeds are written.</returns>
    public static async ValueTask WriteAsync(string folder, CancellationToken cancellationToken)
    {
        foreach (var name in FuzzTargets.Names)
        {
            var targetFolder = Directory.CreateDirectory(Path.Join(folder, name));
            if (FuzzTargets.TryGet(name, out var target))
                await target.WriteSeedsAsync(
                    new SeedWriter(targetFolder.FullName),
                    cancellationToken
                );
        }
    }
}
