// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Secrets.Collections;

namespace NCode.Jwt.AspNetCore;

// See ADR-1625 decision 3.
/// <summary>
/// Provides the options of a JSON Web Key Set endpoint.
/// </summary>
/// <seealso href="/guides/publish-a-jwk-set/"/>
[PublicAPI]
public sealed class JsonWebKeySetEndpointOptions
{
    /// <summary>
    /// Gets or sets the provider whose keys the endpoint publishes, or <see langword="null"/> to publish the keys of
    /// the registered <c>ISecretKeyCollectionProvider</c>. The default is <see langword="null"/>.
    /// </summary>
    public ISecretKeyCollectionProvider? KeyCollectionProvider { get; set; }

    /// <summary>
    /// Gets or sets how long a client may cache the set, sent in whole seconds as the <c>max-age</c> of the
    /// <c>Cache-Control</c> header. It is between zero and one day, and the default is one hour.
    /// </summary>
    public TimeSpan CacheMaxAge { get; set; } = TimeSpan.FromHours(1);
}
