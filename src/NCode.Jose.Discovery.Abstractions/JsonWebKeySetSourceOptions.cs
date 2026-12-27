// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// The options of one named remote <c>JSON Web Key Set (JWK Set)</c> source, validated when the host starts.
/// </summary>
/// <seealso href="/guides/fetch-a-remote-key-set/"/>
[PublicAPI]
public sealed class JsonWebKeySetSourceOptions
{
    /// <summary>
    /// Gets or sets the address of the key set: an absolute <c>https</c> address without user information or a
    /// fragment, or such an <c>http</c> address on a loopback host when <see cref="AllowLoopbackHttp"/> is set.
    /// </summary>
    public string? Address { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the address may name a loopback or a private network host. A link-local
    /// address stays refused. The default value is <see langword="false"/>.
    /// </summary>
    public bool AllowPrivateNetwork { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the address may be an <c>http</c> address on a loopback host:
    /// <c>localhost</c>, a <c>127.0.0.0/8</c> address or <c>[::1]</c>. Such a fetch connects only to a loopback
    /// address, and no certificate authenticates its answer. It needs <see cref="AllowPrivateNetwork"/>. The default
    /// value is <see langword="false"/>.
    /// </summary>
    public bool AllowLoopbackHttp { get; set; }
}
