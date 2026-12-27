// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Describes one fetch of a remote document.
/// </summary>
/// <param name="Address">The address of the document.</param>
/// <param name="AllowPrivateNetwork">
/// <see langword="true"/> to fetch through the client that also reaches loopback and private addresses.
/// </param>
/// <param name="MediaTypes">The media types to ask for and to accept.</param>
/// <param name="ETag">The entity tag of the copy the caller holds, or <see langword="null"/> for none.</param>
internal readonly record struct DocumentRequest(
    Uri Address,
    bool AllowPrivateNetwork,
    IReadOnlyList<string> MediaTypes,
    string? ETag
)
{
    /// <summary>
    /// Gets the name of the client that sends the fetch, or <see langword="null"/> to choose one by
    /// <see cref="AllowPrivateNetwork"/>.
    /// </summary>
    public string? ClientName { get; init; }

    /// <summary>
    /// Gets the largest body size the fetch accepts, in bytes, or <see langword="null"/> for
    /// <see cref="DiscoveryOptions.MaxResponseSizeBytes"/>.
    /// </summary>
    public int? MaxResponseSizeBytes { get; init; }

    /// <summary>
    /// Gets the most redirects the fetch follows, each to an address it vets again; zero, the default, follows none.
    /// </summary>
    public int MaxRedirects { get; init; }

    /// <summary>
    /// Gets a value indicating whether <see cref="Address"/> may be an <c>http</c> address on a loopback host, which
    /// the primary handler connects only to a loopback address; <see langword="false"/>, the default, accepts only
    /// <c>https</c>.
    /// </summary>
    // See ADR-1728.
    public bool AllowLoopbackHttp { get; init; }
}
