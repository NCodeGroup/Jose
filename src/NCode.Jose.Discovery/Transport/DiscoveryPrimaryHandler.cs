// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Creates the primary handler of the clients of a fetch: it never follows a redirect, uses a proxy or keeps cookies,
/// and connects only to vetted addresses.
/// </summary>
internal static class DiscoveryPrimaryHandler
{
    /// <summary>
    /// Creates the primary handler of a fetch.
    /// </summary>
    /// <param name="allowPrivateNetwork">
    /// <see langword="true"/> to accept loopback and private addresses; special-purpose addresses stay refused.
    /// </param>
    /// <returns>The new handler.</returns>
    public static SocketsHttpHandler Create(bool allowPrivateNetwork)
    {
        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.All,
            ConnectCallback = (context, cancellationToken) =>
                DiscoveryConnectCallback.ConnectAsync(
                    context.DnsEndPoint,
                    allowPrivateNetwork,
                    cancellationToken
                ),
        };
    }
}
