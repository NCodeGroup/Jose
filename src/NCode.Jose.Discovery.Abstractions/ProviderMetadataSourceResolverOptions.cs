// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// The limit of the resolver that <c>AddProviderMetadataSourceResolver()</c> registers, validated when the host
/// starts. The fetches, the cache and the refreshes of each source are those of <see cref="DiscoveryOptions"/>.
/// </summary>
/// <seealso href="/guides/discover-a-provider/"/>
[PublicAPI]
public sealed class ProviderMetadataSourceResolverOptions
{
    /// <summary>
    /// Gets or sets the most sources the resolver keeps, one per issuer and kind; at least 1. Past it, the sources
    /// whose copy can no longer answer go first, then the one whose copy stops answering soonest. The default value
    /// is 1 024.
    /// </summary>
    public int MaxSources { get; set; } = 1024;
}
