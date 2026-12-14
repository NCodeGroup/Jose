// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.StatusLists;

/// <summary>
/// Represents the reference of a token to its status in a Token Status List (draft-ietf-oauth-status-list-21 §6.2):
/// the index of its status and the URI of the list that holds it.
/// </summary>
// A sealed class, not a readonly record struct: a struct's default value would skip the constructor's checks and carry
// a null Uri.
[PublicAPI]
public sealed class StatusListReference
{
    /// <summary>
    /// Initializes a new instance of the <see cref="StatusListReference"/> class.
    /// </summary>
    /// <param name="index">The index of the token's status in its list: the <c>idx</c> member.</param>
    /// <param name="uri">The URI of the status list token: the <c>uri</c> member.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="index"/> is negative.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="uri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="uri"/> is empty.</exception>
    public StatusListReference(long index, string uri)
    {
        if (index < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(index),
                index,
                "The index must not be negative."
            );
        }

        ArgumentException.ThrowIfNullOrEmpty(uri);

        Index = index;
        Uri = uri;
    }

    /// <summary>
    /// Gets the index of the token's status in its list: the <c>idx</c> member (draft 21 §6.2).
    /// </summary>
    public long Index { get; }

    /// <summary>
    /// Gets the URI of the status list token: the <c>uri</c> member (draft 21 §6.2).
    /// </summary>
    public string Uri { get; }
}
