// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// The options of one named provider metadata source, validated when the host starts.
/// </summary>
/// <seealso href="/guides/discover-a-provider/"/>
[PublicAPI]
public sealed class ProviderMetadataSourceOptions
{
    /// <summary>
    /// Gets or sets the issuer: an absolute <c>https</c> address without user information, a query or a fragment, or
    /// such an <c>http</c> address on a loopback host when <see cref="AllowLoopbackHttp"/> is set. The document's
    /// <c>issuer</c> must equal it character for character.
    /// </summary>
    public string? Issuer { get; set; }

    /// <summary>
    /// Gets or sets the kind of metadata, the well-known suffix of its address. The default value is
    /// <see cref="ProviderMetadataKinds.OpenIdConfiguration"/>.
    /// </summary>
    public string Kind { get; set; } = ProviderMetadataKinds.OpenIdConfiguration;

    /// <summary>
    /// Gets or sets the address of the document in place of the one the issuer and kind give. The document's
    /// <c>issuer</c> is still checked against <see cref="Issuer"/>.
    /// </summary>
    public string? MetadataAddress { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the document and the key set its <c>jwks_uri</c> names may be on a
    /// loopback or a private network host. A link-local address stays refused. The default value is
    /// <see langword="false"/>.
    /// </summary>
    public bool AllowPrivateNetwork { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the issuer, the metadata address, and the <c>jwks_uri</c> and
    /// endpoints the document names may be <c>http</c> addresses on a loopback host: <c>localhost</c>, a
    /// <c>127.0.0.0/8</c> address or <c>[::1]</c>. Such a fetch connects only to a loopback address, and no
    /// certificate authenticates its answer. It needs <see cref="AllowPrivateNetwork"/>. The default value is
    /// <see langword="false"/>.
    /// </summary>
    public bool AllowLoopbackHttp { get; set; }
}
