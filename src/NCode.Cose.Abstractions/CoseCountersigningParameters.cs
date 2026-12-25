// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Cose;

/// <summary>
/// Describes where a countersignature goes and what it covers besides the message.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1655.
[PublicAPI]
public sealed class CoseCountersigningParameters
{
    /// <summary>
    /// Gets the layer the countersignature counters. The default value is the message body.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <c>null</c>.</exception>
    public CoseCountersignatureTarget Target
    {
        get;
        init => field = value ?? throw new ArgumentNullException(nameof(value));
    } = CoseCountersignatureTarget.Message;

    /// <summary>
    /// Gets the external additional authenticated data of the countersignature.
    /// </summary>
    public ReadOnlyMemory<byte> ExternalAad { get; init; }

    /// <summary>
    /// Gets the content or the ciphertext of a message that carries none, which a countersignature on the message body
    /// needs, or <c>null</c> when the message carries it.
    /// </summary>
    public ReadOnlyMemory<byte>? DetachedContent { get; init; }

    /// <summary>
    /// Gets the type of the message when it carries no tag, or <c>null</c> to refuse an untagged message.
    /// </summary>
    public CoseMessageType? UntaggedMessageType { get; init; }
}
