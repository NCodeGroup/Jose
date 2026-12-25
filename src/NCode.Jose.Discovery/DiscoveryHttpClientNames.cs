// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides the names of the <c>HttpClient</c> instances that fetch remote documents. A test or a host behind an egress
/// proxy replaces a client's primary handler by its name and then owns that client's transport policy.
/// </summary>
/// <seealso href="/guides/fetch-a-remote-key-set/"/>
[PublicAPI]
public static class DiscoveryHttpClientNames
{
    /// <summary>
    /// The name of the client that fetches from public addresses only.
    /// </summary>
    public const string Default = "NCode.Jose.Discovery";

    /// <summary>
    /// The name of the client that also fetches from loopback and private addresses.
    /// </summary>
    public const string PrivateNetwork = "NCode.Jose.Discovery.PrivateNetwork";

    /// <summary>
    /// The name of the client that fetches status list tokens, from public addresses only.
    /// </summary>
    // See ADR-1676 decision 2.
    [Experimental("NCJEXP0002")]
    public const string StatusList = "NCode.Jose.Discovery.StatusList";
}
