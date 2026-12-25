// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text.Json.Nodes;
using JetBrains.Annotations;

namespace NCode.Jose.StatusLists;

/// <summary>
/// Represents the reference of a token to its status in a Token Status List (draft-ietf-oauth-status-list-21 §6.2):
/// the index of its status and the URI of the list that holds it.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// A sealed class, not a readonly record struct: a struct's default value would skip the constructor's checks and carry
// a null Uri.
[PublicAPI]
[Experimental("NCJEXP0002")]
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

    /// <summary>
    /// Creates the value of the <c>status</c> claim that carries this reference in a JSON token, such as a JWT or the
    /// issuer-signed JWT of an SD-JWT: an object whose <c>status_list</c> member holds the <c>idx</c> and the
    /// <c>uri</c> (draft-ietf-oauth-status-list-21 §6.2).
    /// </summary>
    /// <returns>A new object on each call, which the caller adds to one payload.</returns>
    public JsonObject ToStatusClaim() =>
        new()
        {
            [StatusListMemberNames.StatusList] = new JsonObject
            {
                [StatusListMemberNames.Idx] = Index,
                [StatusListMemberNames.Uri] = Uri,
            },
        };
}
