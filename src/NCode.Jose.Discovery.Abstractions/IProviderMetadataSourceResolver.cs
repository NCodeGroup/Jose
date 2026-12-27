// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides the metadata source of an issuer that the host's code names at run time, such as one a configuration
/// reload adds: one source for each issuer and kind, made on first use, which fetches, caches and refreshes the
/// metadata and the key set its <c>jwks_uri</c> names as a registered source does. Its sources reach only public
/// <c>https</c> addresses.
/// </summary>
/// <seealso href="/guides/discover-a-provider/"/>
[PublicAPI]
public interface IProviderMetadataSourceResolver
{
    /// <summary>
    /// Gets the metadata source of an issuer and a kind, making it on first use. The issuer and the kind are checked
    /// before the source is made, and a kept source is returned without checking them again. Name only an issuer
    /// the caller trusts, never one a token names: the keys of its <c>jwks_uri</c> verify the tokens that name it.
    /// </summary>
    /// <param name="issuer">The issuer: an absolute <c>https</c> address without user information, a query or a
    /// fragment, of at most 2048 characters, which the document's <c>issuer</c> must equal character for
    /// character.</param>
    /// <param name="kind">The kind of metadata, the well-known suffix of its address, such as
    /// <see cref="ProviderMetadataKinds.OpenIdConfiguration"/>.</param>
    /// <returns>The metadata source of the issuer and the kind, the same one on each call while the resolver keeps
    /// it.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="issuer"/> or <paramref name="kind"/> is
    /// <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="kind"/> is not one path segment of ASCII letters,
    /// digits, <c>-</c>, <c>.</c> and <c>_</c>.</exception>
    /// <exception cref="DiscoveryException">The issuer is longer than 2048 characters, or is not an absolute
    /// <c>https</c> address without user information, a query or a fragment; its
    /// <see cref="DiscoveryException.FailureCode"/> is <see cref="DiscoveryFailureCodes.AddressRefused"/>, and its
    /// message never holds the issuer.</exception>
    IProviderMetadataSource GetSource(string issuer, string kind);
}
