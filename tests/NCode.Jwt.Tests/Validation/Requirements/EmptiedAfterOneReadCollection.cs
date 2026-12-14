// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections;

namespace NCode.Jwt.Tests.Validation;

/// <summary>
/// A collection that yields its values on its first read and is empty from then on, as a collection that another
/// thread empties between two reads is, so that a check of the caller's collection and a check of a copy disagree.
/// </summary>
/// <param name="values">The values the first read yields.</param>
internal sealed class EmptiedAfterOneReadCollection(params string[] values)
    : IReadOnlyCollection<string>
{
    /// <summary>
    /// Gets the values the next read yields.
    /// </summary>
    private List<string> Values { get; } = [.. values];

    /// <inheritdoc />
    public int Count => Values.Count;

    /// <inheritdoc />
    public IEnumerator<string> GetEnumerator()
    {
        string[] read = [.. Values];
        Values.Clear();
        return ((IEnumerable<string>)read).GetEnumerator();
    }

    /// <inheritdoc />
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
