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
            {
                // A fetch that isn't https connects only to a loopback address (ADR-1728 decision 4).
                var loopbackOnly = !IsHttps(context.InitialRequestMessage);
                return DiscoveryConnectCallback.ConnectAsync(
                    context.DnsEndPoint,
                    allowPrivateNetwork: allowPrivateNetwork,
                    loopbackOnly: loopbackOnly,
                    cancellationToken
                );
            },
        };
    }

    /// <summary>
    /// Determines whether a request goes to an <c>https</c> address.
    /// </summary>
    /// <param name="request">The request the connection is opened for.</param>
    /// <returns><see langword="true"/> when the request's address has the <c>https</c> scheme.</returns>
    private static bool IsHttps(HttpRequestMessage request)
    {
        var scheme = request.RequestUri?.Scheme;
        return string.Equals(scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
    }
}
