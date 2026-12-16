// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Writes the seed files of one target into its folder of the seed corpus.
/// </summary>
/// <param name="folder">The target's folder of the seed corpus.</param>
// See ADR-1692 decision 4.
internal sealed class SeedWriter(string folder)
{
    /// <summary>
    /// Gets the target's folder of the seed corpus.
    /// </summary>
    private string Folder { get; } = folder;

    /// <summary>
    /// Writes one seed file.
    /// </summary>
    /// <param name="name">The file's name.</param>
    /// <param name="bytes">The file's content.</param>
    public void Write(string name, ReadOnlySpan<byte> bytes) =>
        File.WriteAllBytes(Path.Join(Folder, name), bytes);

    /// <summary>
    /// Writes one seed file of UTF-8 text.
    /// </summary>
    /// <param name="name">The file's name.</param>
    /// <param name="text">The file's text, which this method encodes as UTF-8.</param>
    public void Write(string name, string text) =>
        File.WriteAllBytes(Path.Join(Folder, name), SecureEncoding.UTF8.GetBytes(text));
}
