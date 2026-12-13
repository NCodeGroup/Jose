// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.DPoP.Http.Nonces;

// RFC 6454 §4 and RFC 9449 §9; see ADR-1633 decision 5.
/// <summary>
/// Identifies the nonce a server last gave to a named client: the client's name and the origin of the server.
/// </summary>
/// <param name="ClientName">The name of the client.</param>
/// <param name="Origin">The origin, as <c>scheme://host:port</c> with the port always written.</param>
internal readonly record struct DPoPNonceKey(string ClientName, string Origin)
{
    /// <summary>
    /// Creates the key of a client and the origin of a request.
    /// </summary>
    /// <param name="clientName">The name of the client.</param>
    /// <param name="requestUri">The absolute URI of the request.</param>
    /// <returns>The key, with the scheme, host and port of the URI as its origin.</returns>
    public static DPoPNonceKey Create(string clientName, Uri requestUri)
    {
        var origin = requestUri.GetComponents(
            UriComponents.Scheme | UriComponents.Host | UriComponents.StrongPort,
            UriFormat.UriEscaped
        );
        return new DPoPNonceKey(clientName, origin);
    }
}
