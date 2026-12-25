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
    /// Gets or sets the issuer: an absolute <c>https</c> address without user information, a query or a fragment. The
    /// document's <c>issuer</c> must equal it character for character.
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
}
