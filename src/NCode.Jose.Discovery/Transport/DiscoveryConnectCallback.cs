// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Sockets;

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Opens the connection of a fetch, and only to an address the floor allows. The address that is vetted is the address
/// that is connected to, so a name that resolves to a refused address can't be used to reach it.
/// </summary>
internal static class DiscoveryConnectCallback
{
    /// <summary>
    /// Resolves a host, drops the addresses a fetch must not reach, and connects to the first one that answers.
    /// </summary>
    /// <param name="endPoint">The host and port to connect to.</param>
    /// <param name="allowPrivateNetwork">
    /// <see langword="true"/> to accept loopback and private addresses; special-purpose addresses stay refused.
    /// </param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The stream of the connected socket, which owns the socket.</returns>
    /// <exception cref="DiscoveryException">The host resolves to no address a fetch may reach.</exception>
    public static ValueTask<Stream> ConnectAsync(
        DnsEndPoint endPoint,
        bool allowPrivateNetwork,
        CancellationToken cancellationToken
    ) => ConnectAsync(endPoint, allowPrivateNetwork, loopbackOnly: false, cancellationToken);

    /// <summary>
    /// Resolves a host, drops the addresses a fetch must not reach and, for a fetch that isn't <c>https</c>, every
    /// address that isn't loopback, and connects to the first one that answers.
    /// </summary>
    /// <param name="endPoint">The host and port to connect to.</param>
    /// <param name="allowPrivateNetwork">
    /// <see langword="true"/> to accept loopback and private addresses; special-purpose addresses stay refused.
    /// </param>
    /// <param name="loopbackOnly">
    /// <see langword="true"/> to connect only to a loopback address, as a fetch that isn't <c>https</c> does.
    /// </param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The stream of the connected socket, which owns the socket.</returns>
    /// <exception cref="DiscoveryException">The host resolves to no address a fetch may reach.</exception>
    // See ADR-1728 decision 4.
    public static async ValueTask<Stream> ConnectAsync(
        DnsEndPoint endPoint,
        bool allowPrivateNetwork,
        bool loopbackOnly,
        CancellationToken cancellationToken
    )
    {
        var host = endPoint.Host;
        var resolved = await ResolveAsync(host, cancellationToken).ConfigureAwait(false);

        var allowed = new List<IPAddress>(resolved.Length);
        foreach (var address in resolved)
        {
            var refused =
                DiscoveryAddressPolicy.IsRefused(address, allowPrivateNetwork)
                || (loopbackOnly && !DiscoveryAddressPolicy.IsLoopback(address));
            if (!refused)
            {
                allowed.Add(address);
            }
        }

        if (allowed.Count == 0)
        {
            throw new DiscoveryException(
                $"The host '{host}' resolves to no address a fetch may reach."
            )
            {
                FailureCode = DiscoveryFailureCodes.AddressRefused,
            };
        }

        for (var index = 0; index < allowed.Count; index++)
        {
            var address = allowed[index];
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true,
            };
            try
            {
                var remote = new IPEndPoint(address, endPoint.Port);
                await socket.ConnectAsync(remote, cancellationToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException) when (index < allowed.Count - 1)
            {
                socket.Dispose();
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        throw new DiscoveryException($"The host '{host}' has no address a fetch could connect to.");
    }

    /// <summary>
    /// Resolves a host to its addresses, taking an address literal as it is written.
    /// </summary>
    /// <param name="host">The host name or address literal.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The addresses of the host.</returns>
    private static async ValueTask<IPAddress[]> ResolveAsync(
        string host,
        CancellationToken cancellationToken
    )
    {
        if (IPAddress.TryParse(host, out var literal))
        {
            return [literal];
        }

        return await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
    }
}
