// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Cose;

/// <summary>
/// Describes what a decrypting party accepts of an encrypted COSE message: the algorithms it permits, the keys it holds
/// and the external data the message is bound to. Nothing is inferred from the message. Each collection is copied when
/// it is set and refuses <see langword="null"/>, so a change the caller makes to its own collection afterwards changes
/// nothing the serializer checks or applies.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1409, ADR-1680 decision 6 and ADR-1683.
[PublicAPI]
public sealed class CoseDecryptionParameters
{
    /// <summary>
    /// Gets the identifiers of the content encryption algorithms the party permits. The list must not be empty.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public required IReadOnlyCollection<int> ValidAlgorithms
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    }

    /// <summary>
    /// Gets the keys the party holds for the message: the content keys of a <c>COSE_Encrypt0</c> message, or the
    /// recipient keys of a <c>COSE_Encrypt</c> message.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public required IReadOnlyCollection<SecretKey> Keys
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    }

    /// <summary>
    /// Gets the identifiers of the key distribution algorithms the party permits for the recipients of a
    /// <c>COSE_Encrypt</c> message.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyCollection<int> ValidKeyDistributionAlgorithms
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <summary>
    /// Gets the sender keys the party accepts for an ECDH-SS recipient that names its sender's static key by its key
    /// identifier: each one's public key agrees the shared secret with a recipient key.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyCollection<SecretKey> SenderKeys
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <summary>
    /// Gets the external additional authenticated data the message is bound to.
    /// </summary>
    public ReadOnlyMemory<byte> ExternalAad { get; init; }

    /// <summary>
    /// Gets the detached ciphertext, or <c>null</c> when the message carries its ciphertext.
    /// </summary>
    public ReadOnlyMemory<byte>? DetachedContent { get; init; }

    /// <summary>
    /// Gets the labels of critical header parameters the party understands beyond the ones the library does.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyCollection<CoseLabel> UnderstoodCriticalHeaders
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <summary>
    /// Gets the type of the message when it carries no tag, or <c>null</c> to refuse an untagged message.
    /// </summary>
    public CoseMessageType? UntaggedMessageType { get; init; }

    /// <summary>
    /// Gets the Base IV (RFC 9052 §3.1) that a message's <c>Partial IV</c>, left-padded with zeros, is XORed with to
    /// make its nonce: exactly the nonce size of the message's content encryption algorithm. <c>null</c>, the default,
    /// refuses a message with a <c>Partial IV</c> with <c>invalid_header</c>. A message with an <c>IV</c> ignores it.
    /// </summary>
    // See ADR-1737 decision 2.
    public ReadOnlyMemory<byte>? BaseIv { get; init; }

    /// <summary>
    /// Gets the tolerance for the expiry of a key. The default value is five minutes.
    /// </summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);
}
