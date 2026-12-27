// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Sockets;

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Decides whether an IP address is one a fetch must never connect to. The floor refuses special-purpose addresses
/// always, and loopback and private addresses unless a source allows the private network.
/// </summary>
internal static class DiscoveryAddressPolicy
{
    /// <summary>
    /// Gets the networks a fetch never connects to, whatever the source allows.
    /// </summary>
    private static IPNetwork[] AlwaysRefused { get; } =
    [
        IPNetwork.Parse("0.0.0.0/8"),
        IPNetwork.Parse("::/128"),
        IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("fe80::/10"),
        IPNetwork.Parse("100.64.0.0/10"),
        IPNetwork.Parse("224.0.0.0/4"),
        IPNetwork.Parse("ff00::/8"),
        IPNetwork.Parse("240.0.0.0/4"),
        IPNetwork.Parse("192.0.0.0/24"),
        IPNetwork.Parse("192.0.2.0/24"),
        IPNetwork.Parse("198.18.0.0/15"),
        IPNetwork.Parse("198.51.100.0/24"),
        IPNetwork.Parse("203.0.113.0/24"),
        IPNetwork.Parse("2001:db8::/32"),
        IPNetwork.Parse("fec0::/10"),
        IPNetwork.Parse("fd00:ec2::254/128"),
    ];

    /// <summary>
    /// Gets the loopback and private networks a fetch connects to only when a source allows the private network.
    /// </summary>
    private static IPNetwork[] PrivateNetwork { get; } =
    [
        IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("::1/128"),
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("fc00::/7"),
    ];

    /// <summary>
    /// Gets the network whose IPv6 addresses embed an IPv4 address in their last four bytes.
    /// </summary>
    private static IPNetwork Nat64 { get; } = IPNetwork.Parse("64:ff9b::/96");

    /// <summary>
    /// Determines whether a fetch must not connect to an address.
    /// </summary>
    /// <param name="address">The resolved IP address.</param>
    /// <param name="allowPrivateNetwork">
    /// <see langword="true"/> to accept loopback and private addresses; special-purpose addresses stay refused.
    /// </param>
    /// <returns><see langword="true"/> when the address is refused.</returns>
    public static bool IsRefused(IPAddress address, bool allowPrivateNetwork)
    {
        var unwrapped = Unwrap(address);

        foreach (var network in AlwaysRefused)
        {
            if (network.Contains(unwrapped))
            {
                return true;
            }
        }

        if (allowPrivateNetwork)
        {
            return false;
        }

        foreach (var network in PrivateNetwork)
        {
            if (network.Contains(unwrapped))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Determines whether an address is a loopback address, the only kind an <c>http</c> fetch connects to. An
    /// IPv4-mapped address is read as the IPv4 address it carries; a NAT64 address is not, since its traffic leaves
    /// the host through a gateway.
    /// </summary>
    /// <param name="address">The resolved IP address.</param>
    /// <returns><see langword="true"/> when the address is in <c>127.0.0.0/8</c> or is <c>::1</c>.</returns>
    // See ADR-1728 decision 4.
    public static bool IsLoopback(IPAddress address)
    {
        var unmapped = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return IPAddress.IsLoopback(unmapped);
    }

    /// <summary>
    /// Reads an IPv4-mapped IPv6 address, or one in the NAT64 prefix, as the IPv4 address it carries.
    /// </summary>
    /// <param name="address">The address to unwrap.</param>
    /// <returns>The embedded IPv4 address, or the address itself when it embeds none.</returns>
    private static IPAddress Unwrap(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6 || !Nat64.Contains(address))
        {
            return address;
        }

        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out _))
        {
            return address;
        }

        return new IPAddress(bytes[12..]);
    }
}
