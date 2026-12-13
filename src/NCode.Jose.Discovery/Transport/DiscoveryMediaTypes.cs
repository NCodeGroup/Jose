// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Provides the media types a document fetch asks for and accepts.
/// </summary>
internal static class DiscoveryMediaTypes
{
    /// <summary>
    /// The media type of a JSON Web Key Set.
    /// </summary>
    public const string JwkSet = "application/jwk-set+json";

    /// <summary>
    /// The media type of a JSON document.
    /// </summary>
    public const string Json = "application/json";
}
